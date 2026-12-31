//! A `WITH` in a body hands on a name from around it, where a clause behind reads it, and only there. Told by the tree the
//! parser gives, since everything after it reads that.

use engram_cypher::stmt::{Clause, Projection, Query, Stmt, SubqueryBody};
use engram_cypher::{Expr, parse_any};

fn single(src: &str) -> Vec<Clause> {
    match parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")) {
        Stmt::Query(Query::Single(q)) => q.clauses,
        other => panic!("`{src}`: {other:?}"),
    }
}

/// The body of the statement's `CALL`.
fn called(src: &str) -> Vec<Clause> {
    let body = single(src).into_iter().find_map(|c| match c {
        Clause::CallSubquery { query, .. } => Some(query),
        _ => None,
    });
    match body.as_deref() {
        Some(Query::Single(q)) => q.clauses.clone(),
        other => panic!("`{src}`: {other:?}"),
    }
}

/// The names each `WITH` of `clauses` hands on that nobody wrote.
fn handed(clauses: &[Clause]) -> Vec<Vec<String>> {
    let of = |p: &Projection| p.items.iter().filter_map(|i| i.hands_on().map(str::to_string)).collect();
    clauses
        .iter()
        .filter_map(|c| match c {
            Clause::With { proj, .. } => Some(of(proj)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_name_is_handed_on_where_it_is_read_behind() {
    for (body, want) in [
        ("WITH 1 AS a RETURN a + i AS x", vec![vec!["i"]]),
        ("WITH 1 AS a WHERE a > i RETURN a AS x", vec![vec!["i"]]),
        ("WITH 1 AS a WITH a AS b RETURN b + i AS x", vec![vec!["i"], vec!["i"]]),
        ("MATCH (n) WITH count(n) AS c RETURN c + i AS x", vec![vec!["i"]]),
        ("WITH 1 AS a MATCH (i)-->(b) RETURN b.k AS x", vec![vec!["i"]]),
        ("WITH 1 AS a CREATE (i)-[:R]->(:B) RETURN a AS x", vec![vec!["i"]]),
        ("WITH 1 AS a SET i.k = 1 RETURN a AS x", vec![vec!["i"]]),
        ("WITH 1 AS a CALL (i) { RETURN i AS b } RETURN b AS x", vec![vec!["i"]]),
        ("WITH 1 AS a RETURN COUNT { MATCH (n) WHERE n.k = i } AS x", vec![vec!["i"]]),
        // Not where nothing reads it, where it is there, or where it is made anew first.
        ("WITH 1 AS a RETURN a AS x", vec![vec![]]),
        ("WITH i, 1 AS a RETURN a + i AS x", vec![vec![]]),
        ("WITH *, 1 AS a RETURN a + i AS x", vec![vec![]]),
        ("WITH 1 AS a UNWIND [2] AS i RETURN i AS x", vec![vec![]]),
        ("WITH 1 AS a WITH a, 2 AS i RETURN a + i AS x", vec![vec![], vec![]]),
        ("WITH 1 AS a CREATE (i:B) RETURN i AS x", vec![vec![]]),
        ("WITH 1 AS a, 2 AS i WITH a RETURN a AS x", vec![vec![], vec![]]),
        // Nor for the WHERE or the order of the WITH itself, once it is made anew.
        ("WITH 1 AS a, 2 AS i WITH a WHERE i > 1 RETURN a AS x", vec![vec![], vec![]]),
        ("WITH 1 AS a, 2 AS i WITH DISTINCT a ORDER BY i RETURN a AS x", vec![vec![], vec![]]),
        ("WITH 1 AS a MATCH i = SHORTEST 1 (b)-[:R]->+(c) RETURN length(i) AS x", vec![vec![]]),
        // Read behind more than one, and read again behind the clause that made it anew.
        ("WITH 1 AS a WITH 2 AS b WITH 3 AS c RETURN c + i AS x", vec![vec!["i"], vec!["i"], vec!["i"]]),
        ("WITH 1 AS a WITH 2 AS i WITH 3 AS c, i RETURN c + i AS x", vec![vec![], vec![], vec![]]),
        ("WITH 1 AS a UNWIND [i] AS i RETURN a + i AS x", vec![vec!["i"]]),
        // Up to the clause that makes it anew.
        ("WITH 1 AS a WITH a, i + 1 AS i WITH a RETURN a AS x", vec![vec!["i"], vec![], vec![]]),
        ("WITH 1 AS a RETURN [i IN [1] | i] AS x", vec![vec![]]),
    ] {
        let src = format!("UNWIND [1] AS i CALL (i) {{ {body} }} RETURN x");
        assert_eq!(handed(&called(&src)), want, "`{body}`");
        let all = format!("UNWIND [1] AS i CALL (*) {{ {body} }} RETURN x");
        assert_eq!(handed(&called(&all)), want, "`{body}`, all of the row");
    }
}

/// What a body takes in by the `WITH` that begins it goes with the next.
#[test]
fn a_name_taken_in_by_a_with_is_an_ordinary_one() {
    let src = "UNWIND [1] AS i CALL { WITH i WITH 1 AS a RETURN a + i AS x } RETURN x";
    assert_eq!(handed(&called(src)), vec![Vec::<String>::new(), Vec::new()]);
}

#[test]
fn a_subquery_expression_has_every_name_around_it() {
    let src = "MATCH (n) WHERE EXISTS { WITH 1 AS a MATCH (n)-->(m) RETURN m } RETURN n";
    let clauses = single(src);
    let Some(Clause::Match { where_: Some(Expr::ExistsSub(body)), .. }) = clauses.first() else {
        panic!("`{src}`: {clauses:?}")
    };
    let SubqueryBody::Query(q) = body.as_ref() else { panic!("`{src}`") };
    assert_eq!(handed(&q.clauses), vec![vec!["n"]]);
}

/// The name a column is given is not around what the column is made of, nor an `UNWIND`'s around its list.
#[test]
fn a_name_that_is_not_there_yet_is_around_nothing() {
    for src in [
        "RETURN COUNT { WITH 1 AS a MATCH (m) RETURN m } AS m",
        "WITH COUNT { WITH 1 AS a MATCH (m) RETURN m } AS m RETURN m",
        "UNWIND COLLECT { WITH 1 AS a MATCH (m) RETURN m.k } AS m RETURN m",
    ] {
        assert!(!format!("{:?}", single(src)).contains("text: Some(\"\")"), "an item was added: `{src}`");
    }
    let there = "MATCH (m) RETURN COUNT { WITH 1 AS a MATCH (m) RETURN m } AS c";
    assert!(format!("{:?}", single(there)).contains("text: Some(\"\")"), "the control: `{there}`");
}

/// `CALL` of a body with `withs` `WITH`s that name nothing, behind which each of `names` is read.
fn through(names: &[String], withs: usize) -> String {
    let given: Vec<String> = names.iter().map(|x| format!("1 AS {x}")).collect();
    format!(
        "WITH {} CALL ({}) {{ {}RETURN {} AS s }} RETURN s",
        given.join(", "),
        names.join(", "),
        "WITH 1 AS a ".repeat(withs),
        names.join(" + ")
    )
}

fn numbered(names: usize) -> Vec<String> {
    (0..names).map(|i| format!("x{i}")).collect()
}

const REFUSED: &str = "a CALL's names are handed on through too many WITHs";

/// WHAT IS MADE FOR A STATEMENT IS BOUNDED BEFORE IT IS MADE: so many names, each by each `WITH`, and no more.
#[test]
fn names_are_handed_on_so_often_and_no_oftener() {
    let most = engram_cypher::clause::NAMES_HANDED_ON_MOST;
    let names = numbered(1_000);
    let under = most / names.len();
    let made = handed(&called(&through(&names, under)));
    assert_eq!(made.iter().map(Vec::len).sum::<usize>(), under * names.len(), "just below the bound each is handed on");
    // A name counts by its length too, and two bodies count together.
    let long = vec!["l".repeat(100_000)];
    let two = format!("{} UNION ALL {}", through(&names, under / 2 + 1), through(&names, under / 2 + 1));
    for (what, src) in
        [("one WITH more", through(&names, under + 1)), ("a long name", through(&long, 100)), ("two bodies", two)]
    {
        match parse_any(&src) {
            Err(e) => assert!(e.to_string().contains(REFUSED), "{what}: {e}"),
            Ok(_) => panic!("handed on past the bound, and not refused: {what}"),
        }
    }
}

/// So many `WITH`s that the parser reckons them too deep are refused for that, before a name is looked at.
#[test]
fn more_withs_than_a_statement_may_nest_are_refused_as_before() {
    let e = parse_any(&through(&numbered(1_000), 10_000)).expect_err("ten thousand WITHs").to_string();
    assert!(!e.contains(REFUSED), "the depth is asked first: {e}");
}

/// A statement in which no `WITH` lets go of a name that is read is the same tree, whatever stands around it: that of the
/// clauses read by themselves.
#[test]
fn one_with_nothing_to_hand_on_is_left_as_it_was_read() {
    for body in [
        "MATCH (n:A) WITH n, count(*) AS c RETURN c AS x",
        "MATCH (n:A) WITH n.k AS k ORDER BY k LIMIT 2 RETURN k AS x",
        "UNWIND [1, 2] AS a WITH DISTINCT a RETURN a AS x",
        "MATCH (n:A) WITH * RETURN n.k AS x",
        "WITH 1 AS a UNWIND [2] AS i RETURN i AS x",
    ] {
        assert_eq!(called(&format!("UNWIND [1] AS i CALL (i) {{ {body} }} RETURN x")), single(body), "`{body}`");
    }
    // `RETURN *` gives what it gave.
    let with = called("UNWIND [1] AS i CALL (i) { WITH 1 AS b, 2 AS a WHERE a > i RETURN * } RETURN a, b");
    let Some(Clause::Return { proj }) = with.last() else { panic!("{with:?}") };
    let names: Vec<&Expr> = proj.items.iter().map(|i| &i.expr).collect();
    assert!(!proj.star);
    assert_eq!(names, [&Expr::Var("a".into()), &Expr::Var("b".into())]);
}
