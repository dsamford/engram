//! A quantified relationship, `(a)-[r:R]->{1,3}(b)`, is the older
//! `(a)-[r:R*1..3]->(b)` written with its length outside. A condition inside
//! its brackets is asked of each relationship, so it is an `all(…)` over them.

use engram_cypher::{parse_expression, parse_statement};

fn same(short: &str, whole: &str) {
    assert_eq!(
        parse_statement(short).unwrap_or_else(|e| panic!("`{short}`: {e}")),
        parse_statement(whole).unwrap_or_else(|e| panic!("`{whole}`: {e}")),
        "`{short}`"
    );
}

fn refused(src: &str) -> String {
    match parse_statement(src) {
        Ok(_) => panic!("`{src}` parses"),
        Err(e) => e.to_string(),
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
fn each_quantifier_is_its_two_bounds() {
    for (quantifier, older) in [
        ("{2}", "*2..2"),
        ("{0}", "*0..0"),
        ("{1,3}", "*1..3"),
        ("{0,3}", "*0..3"),
        ("{2,}", "*2.."),
        ("{,3}", "*0..3"),
        ("{,}", "*0.."),
        ("+", "*1.."),
        ("*", "*0.."),
        (" { 1 , 3 } ", "*1..3"),
        ("{9223372036854775807}", "*9223372036854775807..9223372036854775807"),
    ] {
        for (left, right) in [("-", "->"), ("<-", "-"), ("-", "-"), ("<-", "->")] {
            same(
                &format!("MATCH (a){left}[r:R|S {{x: 1}}]{right}{quantifier}(b) RETURN r"),
                &format!("MATCH (a){left}[r:R|S{older} {{x: 1}}]{right}(b) RETURN r"),
            );
            same(
                &format!("MATCH p = (a){left}{right}{quantifier}(b:B)-->(c) RETURN p"),
                &format!("MATCH p = (a){left}[{older}]{right}(b:B)-->(c) RETURN p"),
            );
        }
    }
}

#[test]
fn a_condition_inside_is_asked_of_each_relationship() {
    same(
        "MATCH (a)-[r:R WHERE r.x = 1]->{1,3}(b) RETURN r",
        "MATCH (a)-[r:R*1..3]->(b) WHERE all(r IN r WHERE r.x = 1) RETURN r",
    );
    same("MATCH (a)-[r:!R]->+(b) RETURN r", "MATCH (a)-[r*1..]->(b) WHERE all(r IN r WHERE NOT r:R) RETURN r");
    // The type's condition and the WHERE are one, and the clause's follows.
    same(
        "MATCH (a:A|B)-[r:!R WHERE r.x = 1]->{2}(b WHERE b.y = 2) WHERE a.z = 3 RETURN r",
        "MATCH (a)-[r*2..2]->(b) \
         WHERE ((a:A OR a:B) AND all(r IN r WHERE NOT r:R AND r.x = 1)) AND (b.y = 2 AND a.z = 3) RETURN r",
    );
    // Without a quantifier it is a condition on the one relationship.
    same("MATCH (a)-[r:R WHERE r.x = 1]->(b) RETURN r", "MATCH (a)-[r:R]->(b) WHERE r.x = 1 RETURN r");
}

/// ONE THAT HAS NO NAME is given a hidden one, a name for each.
#[test]
fn an_unnamed_one_with_a_condition_is_given_a_hidden_name() {
    let q = parse_statement("MATCH (a)-[:!R]->+(b)-[WHERE a.x = 1]->{0,2}(c) RETURN 1 AS x").expect("parses");
    let text = format!("{q:?}");
    let names: std::collections::BTreeSet<&str> = text
        .match_indices("\\0at")
        .map(|(i, _)| {
            let rest = &text[i..];
            &rest[..rest.find('"').expect("a closing quote")]
        })
        .collect();
    assert_eq!(names.len(), 2, "{text}");
    assert_eq!(text.matches("ListPredicate").count(), 2, "{text}");
}

#[test]
fn it_is_read_wherever_a_pattern_is() {
    same(
        "MATCH (a) WHERE (a)-[:R]->+(:B) RETURN a",
        "MATCH (a) WHERE (a)-[:R*1..]->(:B) RETURN a",
    );
    same(
        "MATCH (a) WHERE exists((a)-[:R]->{2}(:B)) RETURN a",
        "MATCH (a) WHERE exists((a)-[:R*2..2]->(:B)) RETURN a",
    );
    // In a WHERE: an item of a RETURN keeps the text it was written as, which
    // names its column, and the two are written differently.
    same(
        "MATCH (a) WHERE [p = (a)-[:R]->{1,2}(b) WHERE b.x = 1 | length(p)] = [1] RETURN a",
        "MATCH (a) WHERE [p = (a)-[:R*1..2]->(b) WHERE b.x = 1 | length(p)] = [1] RETURN a",
    );
    same(
        "MATCH (a) WHERE COUNT { (a)--+(b) } = 2 AND EXISTS { MATCH (a)<-[:R]-*(c) } RETURN a",
        "MATCH (a) WHERE COUNT { (a)-[*1..]-(b) } = 2 AND EXISTS { MATCH (a)<-[:R*0..]-(c) } RETURN a",
    );
    same("OPTIONAL MATCH (a)-->*(b) RETURN b", "OPTIONAL MATCH (a)-[*0..]->(b) RETURN b");
}

/// ARITHMETIC STAYS ARITHMETIC. In an expression `(a)--+(b)` was `a - (-(+b))`
/// before there were quantifiers; `--{1,}` says the pattern.
#[test]
fn a_plus_after_two_minus_signs_in_an_expression_is_a_sign() {
    assert_eq!(parse_expression("(a)--+(b)").expect("arithmetic"), parse_expression("a - -+b").expect("arithmetic"));
    assert_eq!(
        parse_expression("(a)--{1,}(b)").expect("a pattern"),
        parse_expression("(a)-[*1..]-(b)").expect("a pattern"),
    );
    assert_eq!(
        parse_expression("(a)-->+(b)").expect("a pattern"),
        parse_expression("(a)-[*1..]->(b)").expect("a pattern"),
    );
}

#[test]
fn what_no_quantifier_is_is_refused() {
    for quantifier in ["{}", "{3,1}", "{-1}", "{1,-2}", "{1.5}", "{1..3}", "{n}", "{$n}", "{1,2", "{1 2}", "?", "+*", "{1}{2}"] {
        refused(&format!("MATCH (a)-[:R]->{quantifier}(b) RETURN b"));
    }
    refused("MATCH (a)-[:R]->{9223372036854775808}(b) RETURN b");
}

#[test]
fn where_none_may_stand_it_is_refused_by_name() {
    for (src, says) in [
        ("CREATE (a)-[:R]->{2}(b)", "CREATE or MERGE"),
        ("MERGE (a)-[:R]->+(b)", "CREATE or MERGE"),
        ("MATCH p = shortestPath((a)-[:R]->+(b)) RETURN p", "shortestPath"),
        ("MATCH p = allShortestPaths((a)-[:R]->{1,3}(b)) RETURN p", "shortestPath"),
        ("MATCH (a)-[:R*1..2]->{1,3}(b) RETURN b", "not both"),
        ("MATCH (a)-[r:!R*1..3]->(b) RETURN b", "after the relationship"),
        ("MATCH (a)-[r:R*1..3 WHERE r.x = 1]->(b) RETURN b", "after the relationship"),
    ] {
        let words = refused(src);
        assert!(words.contains(says), "`{src}`: {words}");
    }
    // A quantified PATH is another thing: read in a MATCH, and nothing to make.
    parse_statement("MATCH ((a)-[:R]->(b)){1,3} RETURN a").expect("a repeated part of a MATCH");
    for src in ["CREATE ((a)-[:R]->(b)){2}", "MERGE ((a)-[:R]->(b)){2}"] {
        let words = refused(src);
        assert!(words.contains("CREATE or MERGE"), "`{src}`: {words}");
    }
}

/// MANY of them, and a condition near the limit, are held to the stack budget.
#[test]
fn many_are_charged_as_their_conditions_are() {
    on_a_sized_stack(|| {
        parse_statement("MATCH (a)-[:!R]->+(b)-[:!R]->+(c)-[:!R]->+(d)-[:!R]->+(e) RETURN e").expect("four hops");
        let deep = format!("MATCH (a)-[r WHERE {}r.x]->+(b) RETURN b", "NOT ".repeat(5_000));
        assert!(parse_statement(&deep).is_err());
        let hops = "-[r WHERE r.x = 1]->+()".repeat(5_000);
        assert!(parse_statement(&format!("MATCH (){hops} RETURN 1 AS x")).is_err());
    });
}
