//! Neo4j's label expressions (`A|B`, `A&B`, `!A`, `%`, parentheses) and a WHERE
//! inside a pattern. Labels all required are the pattern's own; anything else
//! is a condition the clause's WHERE holds, so each form is another statement
//! written shorter.

use engram_cypher::stmt::SubqueryBody;
use engram_cypher::{Expr, parse_expression, parse_statement};

fn same(short: &str, whole: &str) {
    assert_eq!(
        parse_statement(short).unwrap_or_else(|e| panic!("`{short}`: {e}")),
        parse_statement(whole).unwrap_or_else(|e| panic!("`{whole}`: {e}")),
        "`{short}`"
    );
}

/// Run `f` on a thread with the stack a parse is owed, as a server gives one:
/// a test's own thread has less, and a deep statement would overflow it before
/// the limit that refuses it.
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
fn a_nodes_label_expression_is_its_labels_and_a_condition() {
    same("MATCH (n:A&B) RETURN n", "MATCH (n:A:B) RETURN n");
    same("MATCH (n:A|B) RETURN n", "MATCH (n) WHERE n:A OR n:B RETURN n");
    same("MATCH (n:!A) RETURN n", "MATCH (n) WHERE NOT n:A RETURN n");
    same("MATCH (n:%) RETURN n", "MATCH (n) WHERE size(labels(n)) > 0 RETURN n");
    // A label that is required stays where the planner reads it.
    same("MATCH (n:A&(B|C)) RETURN n", "MATCH (n:A) WHERE n:B OR n:C RETURN n");
    same("MATCH (n:A&!B {x: 1}) WHERE n.y = 2 RETURN n", "MATCH (n:A {x: 1}) WHERE NOT n:B AND n.y = 2 RETURN n");
    // `!` before `&` before `|`.
    same("MATCH (n:!A&B|C) RETURN n", "MATCH (n) WHERE (NOT n:A AND n:B) OR n:C RETURN n");
    same("MATCH (n:!(A|B)) RETURN n", "MATCH (n) WHERE NOT (n:A OR n:B) RETURN n");
}

#[test]
fn a_relationships_type_expression_is_its_types_and_a_condition() {
    same("MATCH ()-[r:A|B]->() RETURN r", "MATCH ()-[r:A|:B]->() RETURN r");
    same("MATCH ()-[r:%]->() RETURN r", "MATCH ()-[r]->() RETURN r");
    same("MATCH ()-[r:%&!A]->() RETURN r", "MATCH ()-[r]->() WHERE true AND NOT r:A RETURN r");
    same("MATCH ()-[r:!A]->() RETURN r", "MATCH ()-[r]->() WHERE NOT r:A RETURN r");
    same("MATCH ()-[r:!A&!B]->() RETURN r", "MATCH ()-[r]->() WHERE NOT r:A AND NOT r:B RETURN r");
}

#[test]
fn a_where_inside_a_pattern_is_the_clauses() {
    same("MATCH (n:A WHERE n.x > 1) RETURN n", "MATCH (n:A) WHERE n.x > 1 RETURN n");
    same(
        "MATCH (a WHERE a.x = 1)-[r:R WHERE r.y = 2]->(b {z: 3} WHERE b.w = 4) WHERE a.v = 5 RETURN a",
        "MATCH (a)-[r:R]->(b {z: 3}) WHERE (a.x = 1 AND r.y = 2) AND (b.w = 4 AND a.v = 5) RETURN a",
    );
    same("OPTIONAL MATCH (n:A|B WHERE n.x = 1) RETURN n", "OPTIONAL MATCH (n) WHERE (n:A OR n:B) AND n.x = 1 RETURN n");
    same(
        "MATCH (a) WHERE EXISTS { (a)-[:R]->(b:B|C) WHERE b.x = 1 } RETURN a",
        "MATCH (a) WHERE EXISTS { (a)-[:R]->(b) WHERE (b:B OR b:C) AND b.x = 1 } RETURN a",
    );
    // In a WHERE, for a RETURN's item keeps its text as it was written.
    same(
        "MATCH (a) WHERE size([(a)-[:R]->(b:!B WHERE b.x = 1) WHERE b.y = 2 | b.z]) > 0 RETURN a",
        "MATCH (a) WHERE size([(a)-[:R]->(b) WHERE NOT b:B AND b.x = 1 AND b.y = 2 | b.z]) > 0 RETURN a",
    );
}

/// A PATTERN AS A PREDICATE that holds a condition is the EXISTS over it, and
/// is told apart from one that was written.
#[test]
fn a_pattern_predicate_with_a_condition_is_an_exists() {
    let body = |src: &str| match parse_expression(src).expect(src) {
        Expr::ExistsSub(body) => match *body {
            SubqueryBody::Pattern { pattern, where_, bare } => (pattern, where_, bare),
            other => panic!("`{src}`: {other:?}"),
        },
        other => panic!("`{src}`: {other:?}"),
    };
    let (pattern, where_, bare) = body("(a)-[:R]->(b:B|C)");
    let written = body("EXISTS { (a)-[:R]->(b) WHERE b:B OR b:C }");
    assert_eq!((pattern, where_), (written.0, written.1));
    assert!(bare && !written.2);
    assert!(matches!(parse_expression("(a)-[:R]->(b:B&C)").expect("p"), Expr::PatternPredicate(_)));
}

/// IN AN EXPRESSION the same operators are a condition on the value.
#[test]
fn a_label_predicate_takes_the_same_operators() {
    for (short, whole) in [
        ("n:A|B", "n:A OR n:B"),
        ("n:A&B", "n:A:B"),
        ("n:!A", "NOT n:A"),
        ("n:(A|B)&!C AND n.x = 1", "((n:A OR n:B) AND NOT n:C) AND n.x = 1"),
        ("any(x IN xs WHERE x:A|B)", "any(x IN xs WHERE x:A OR x:B)"),
        ("n:A = true", "(n:A) = true"),
    ] {
        assert_eq!(parse_expression(short).expect(short), parse_expression(whole).expect(whole), "`{short}`");
    }
}

/// THE BAR OF A COMPREHENSION still ends its filter, and brackets give it back
/// to the labels.
#[test]
fn a_comprehensions_bar_is_its_own() {
    for (src, filter) in [
        ("[x IN xs WHERE x:A | x.name]", "x:A"),
        ("[x IN xs WHERE x:A | x]", "x:A"),
        ("[x IN xs WHERE NOT x:A | x]", "NOT x:A"),
        ("[x IN xs WHERE (x:A|B) | x]", "x:A OR x:B"),
        ("[x IN xs WHERE x:A&B | x]", "x:A:B"),
    ] {
        let Expr::ListComp { filter: Some(got), map: Some(_), .. } = parse_expression(src).expect(src) else {
            panic!("`{src}` is a filter and a map");
        };
        assert_eq!(*got, parse_expression(filter).expect(filter), "`{src}`");
    }
    assert!(matches!(
        parse_expression("[(a)-->(b) WHERE b:A | b]").expect("p"),
        Expr::PatternComp { filter: Some(_), .. }
    ));
}

/// AN UNNAMED NODE with a condition is given a name no statement can see, and
/// two of them two names.
#[test]
fn an_unnamed_node_is_given_a_hidden_name() {
    let q = parse_statement("MATCH (:A|B)-[:!R]->(:%) RETURN 1 AS x").expect("parses");
    let text = format!("{q:?}");
    let names: std::collections::BTreeSet<&str> = text.match_indices("\\0at").map(|(i, _)| {
        let rest = &text[i..];
        &rest[..rest.find('"').expect("a closing quote")]
    }).collect();
    assert_eq!(names.len(), 3, "{text}");
}

#[test]
fn a_pattern_that_is_made_takes_names_alone() {
    same("CREATE (n:A&B)", "CREATE (n:A:B)");
    same("MERGE (n:A&B {x: 1})", "MERGE (n:A:B {x: 1})");
    for src in [
        "CREATE (n:A|B)",
        "CREATE (n:!A)",
        "CREATE (n:%)",
        "CREATE (n:A WHERE n.x = 1)",
        "MERGE (n:A|B)",
        "MERGE (a)-[:!R]->(b)",
        "CREATE (a)-[:R WHERE true]->(b)",
        "MATCH (n) SET n:A|B",
    ] {
        assert!(parse_statement(src).is_err(), "`{src}`");
    }
}

/// WHAT IS NOT ANSWERED IS REFUSED, and so is what Neo4j refuses.
#[test]
fn the_rest_is_refused() {
    for src in [
        "MATCH (n:A:B|C) RETURN n",
        "MATCH (n:A|B:C) RETURN n",
        "MATCH (n:A&B:C) RETURN n",
        "MATCH (n:) RETURN n",
        "MATCH (n:A|) RETURN n",
        "MATCH (n:(A|B) RETURN n",
        "MATCH ()-[r:!A*1..3]->() RETURN r",
        "MATCH ()-[r:A*1..3 WHERE r.x = 1]->() RETURN r",
        "MATCH p = shortestPath((a)-[:!A]->(b)) RETURN p",
        "MATCH (n) WHERE n.x != 1 RETURN n",
    ] {
        assert!(parse_statement(src).is_err(), "`{src}`");
    }
}

/// A LONG OR DEEP ONE is held to the limits every expression is.
#[test]
fn a_long_one_parses_and_a_deep_one_is_refused() {
    on_a_sized_stack(|| {
        let many: Vec<String> = (0..2_000).map(|i| format!("L{i}")).collect();
        parse_statement(&format!("MATCH (n:{}) RETURN n", many.join("|"))).expect("two thousand labels");
        for deep in ["!".repeat(5_000) + "A", format!("{}A{}", "(".repeat(5_000), ")".repeat(5_000))] {
            assert!(parse_statement(&format!("MATCH (n:{deep}) RETURN n")).is_err());
            assert!(parse_expression(&format!("n:{deep}")).is_err());
        }
    });
}
