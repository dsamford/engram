//! `shortestPath(..)` and `allShortestPaths(..)` where an expression stands: which path each
//! is read as, that both ends are reads of the row, and what is refused.

use engram_cypher::reads::Reads;
use engram_cypher::stmt::Shortest;
use engram_cypher::{Expr, parse_expression, parse_statement};

fn read(src: &str) -> Expr {
    parse_expression(src).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

fn refused(src: &str) -> String {
    match parse_expression(src) {
        Ok(e) => panic!("`{src}` is read as {e:?}"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn each_word_asks_for_its_own_paths() {
    for (src, kind, one_of) in [
        ("shortestPath((a)-[:R*]->(b))", Shortest::One, true),
        ("SHORTESTPATH((a)<-[:R*..5]-(b))", Shortest::One, true),
        ("shortestPath((a:A {x: 1})-[r:R|S*0..]-(b))", Shortest::One, true),
        ("shortestPath((a)-->(b))", Shortest::One, true),
        ("allShortestPaths((a)-[*2..]-(b))", Shortest::All, false),
    ] {
        let e = read(src);
        let path = e.as_shortest_path().unwrap_or_else(|| panic!("`{src}` is read as {e:?}"));
        assert_eq!(path.shortest, Some(kind), "`{src}`");
        assert_eq!((path.start.var.as_deref(), path.hops.len()), (Some("a"), 1), "`{src}`");
        assert_eq!(path.hops[0].1.var.as_deref(), Some("b"), "`{src}`");
        // A path for the one, a list for the other.
        let Expr::Case { otherwise: Some(found), .. } = &e else { panic!("`{src}` is read as {e:?}") };
        assert_eq!(matches!(found.as_ref(), Expr::Call { name, .. } if name == "head"), one_of, "`{src}`");
        assert!(e.has_subquery() && e.names_a_variable() && !e.draws(), "`{src}`");
    }
    // A comprehension a statement writes is one.
    assert!(read("[p = shortestPath((a)-[:R*]->(b)) | p]").as_shortest_path().is_none());
    assert!(
        read("CASE WHEN a IS NULL THEN null ELSE [p = shortestPath((a)-[:R*]->(b)) | p] END")
            .as_shortest_path()
            .is_none()
    );
}

#[test]
fn it_stands_wherever_an_expression_does() {
    for src in [
        "MATCH (a), (b) RETURN shortestPath((a)-[:R*]->(b))",
        "MATCH (a), (b) WITH a, shortestPath((a)-[:R*]->(b)) AS p WHERE p IS NOT NULL RETURN p",
        "MATCH (a), (b) WHERE length(shortestPath((a)-[:R*]->(b))) < 3 RETURN a",
        "MATCH (a), (b) WHERE shortestPath((a)-[:R*]->(b)) IS NOT NULL AND (a)-->(b) RETURN a",
        "MATCH (a), (b) RETURN [shortestPath((a)-[:R*]->(b)), allShortestPaths((a)-[:R*]->(b))] AS l",
        "MATCH (a), (b) RETURN CASE WHEN a = b THEN null ELSE shortestPath((a)-[:R*]->(b)) END AS p",
        "MATCH (a), (b) RETURN {p: (shortestPath((a)-[:R*]->(b)))} AS m",
        "MATCH (a), (b) RETURN nodes(shortestPath((a)-[:R*]->(b)))[1].x AS x",
        "MATCH (a) RETURN [b IN $ends | shortestPath((a)-[:R*]->(b))] AS ps",
        "MATCH (a), (b) RETURN a ORDER BY length(shortestPath((a)-[:R*]->(b)))",
        "MATCH (a), (b) UNWIND allShortestPaths((a)-[:R*]->(b)) AS p RETURN p",
        "MATCH (a), (b) RETURN shortestPath((a {x: length(shortestPath((b)-[*]->(a)))})-[:R*]->(b)) AS p",
    ] {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
        assert!(!q.may_write(), "`{src}`");
    }
    // As a path of a MATCH it is read as before.
    parse_statement("MATCH p = shortestPath((:A)-[:R*]->(:B)) RETURN p").expect("a MATCH");
}

/// Written twice it is one expression, wherever each stands: an ORDER BY that repeats a
/// grouping key is known by that.
#[test]
fn written_twice_it_is_one_expression() {
    let Expr::List(both) = read("[shortestPath((a)-[:R*]->(b)), shortestPath((a)-[:R*]->(b))]") else {
        panic!("a list")
    };
    assert_eq!(both.len(), 2);
    assert!(both[0] == both[1], "one expression written twice is read as two: {both:?}");
    assert!(both[0] != read("shortestPath((a)-[:R*]->(c))") && both[0] != read("allShortestPaths((a)-[:R*]->(b))"));
}

/// An end is a name of the row's, and there is one relationship between the two.
#[test]
fn what_it_cannot_be_is_refused_by_name() {
    for (src, says) in [
        ("shortestPath((:A)-[:R*]->(b))", "two nodes bound before it"),
        ("shortestPath((a)-[:R*]->())", "two nodes bound before it"),
        ("allShortestPaths((a)-[:R*]->(:A|B))", "two nodes bound before it"),
        ("shortestPath((a))", "one relationship"),
        ("shortestPath((a)-[:R*]->(m)-[:S*]->(b))", "one relationship"),
        ("shortestPath((a)-[:R]->+(b))", "no quantifier inside shortestPath"),
        ("shortestPath((a)-[:!R]->(b))", "a relationship of plain types in shortestPath"),
        ("shortestPath(a, b)", "expected"),
        ("shortestPath", "`(` after shortestPath"),
    ] {
        let said = refused(src);
        assert!(said.contains(says), "`{src}` is refused as {said}");
    }
}

/// A parameter it reads is told where a statement's are.
#[test]
fn its_parameters_are_told() {
    let q =
        parse_statement("MATCH (a), (b) RETURN shortestPath((a)-[:ROAD*]->(b {code: $wanted}))").expect("a statement");
    assert!(Reads::of_query(&q).params.contains("wanted"), "what it reads by parameter");
}
