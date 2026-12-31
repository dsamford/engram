//! `ORDER`, `ASC`, `DESC`, `END`, `STARTS`, `ENDS` and `CONTAINS` name a
//! variable as they stand, as in Neo4j: `MATCH (order:Order) RETURN order`.
//! Each statement here is read as the one with those names in backticks, and
//! the words are still what they were where the language wants them.

use engram_cypher::{ClausesDo, Scope, Stmt, Value, eval, parse_any, parse_expression, what_its_clauses_do};

const WORDS: [&str; 9] = ["order", "asc", "ascending", "desc", "descending", "end", "starts", "ends", "contains"];

/// `src` with each lower-cased word of [`WORDS`] in backticks: the words of
/// the language are in capitals here.
fn quoted(src: &str) -> String {
    src.split_inclusive(|c: char| !c.is_ascii_alphanumeric())
        .map(|part| {
            let word = part.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
            if WORDS.contains(&word) { format!("`{word}`{}", &part[word.len()..]) } else { part.to_string() }
        })
        .collect()
}

/// A statement as text, without the source each projected expression keeps,
/// which the backticks are in.
fn without_texts(stmt: &Stmt) -> String {
    format!("{stmt:?}").replace('`', "")
}

#[test]
fn a_name_of_such_a_word_is_read_as_it_is_in_backticks() {
    for src in [
        "MATCH (order:Order) RETURN order",
        "MATCH (order:Order {id: 1})-[desc:HOLDS]->(end) WHERE order.total > 1 RETURN end.name AS name, desc.k",
        "MATCH (order:Order) RETURN order.total ORDER BY order.total DESC",
        "MATCH (a)-->(b) RETURN b.k AS desc ORDER BY desc DESC, a.k ASC",
        "MATCH end = (a)-->(b) RETURN length(end)",
        "MATCH end = ANY SHORTEST (a:Stop)-[:NEXT]->+(b:Stop) RETURN length(end)",
        "MATCH (a), order = (a) ((x)-->(y)){1,3} (desc) RETURN length(order), desc.k",
        "MATCH (a) WHERE (a)-->(:Stop {k: 1}) AND NOT (a)-[:HOLDS]->(:Stop) RETURN a AS order",
        "MATCH (a:Order) WITH a AS order WHERE NOT order.done RETURN order {.total, end: 1}",
        "MATCH (start:Stop), (end:Stop) WHERE start <> end CREATE (start)-[:NEXT]->(end)",
        "MATCH (order:Order) SET order.k = 1, order:Done REMOVE order.old",
        "MATCH (order:Order) DETACH DELETE order",
        "INSERT (order:Order {k: 1})-[:HOLDS]->(end:Stop) RETURN order, end",
        "MERGE (order:Order {id: 1}) ON CREATE SET order.k = 1 RETURN order",
        "RETURN [end IN [1, 2] WHERE end > 1 | end] AS ends, all(asc IN [1] WHERE asc = 1) AS a, any(desc IN [1] WHERE desc = 1) AS b",
        "WITH 1 AS end RETURN CASE WHEN end > 0 THEN end ELSE end END AS r",
        "WITH 1 AS end RETURN CASE end WHEN 1 THEN 'a' END AS r",
        "WITH 'abc' AS starts, 'b' AS contains RETURN starts STARTS WITH 'a', starts CONTAINS contains, starts ENDS WITH 'c'",
        "MATCH (a:Order) WHERE EXISTS { (a)-->(end:Stop) WHERE end.k = 1 } RETURN a",
        "UNWIND [1] AS order FOREACH (end IN [order] | CREATE (:Stop {k: end}))",
    ] {
        let with_backticks = quoted(src);
        assert_ne!(src, with_backticks);
        let want = parse_any(&with_backticks).unwrap_or_else(|e| panic!("`{with_backticks}`: {e}"));
        let read = parse_any(src).unwrap_or_else(|e| panic!("a word was not taken for a variable's name: `{src}`: {e}"));
        assert_eq!(without_texts(&read), without_texts(&want), "`{src}` is not read as `{with_backticks}`");
    }
}

#[test]
fn such_a_variable_has_the_value_it_was_given() {
    let mut scope = Scope::default();
    scope.bind("end", Value::Int(3));
    let e = parse_expression("CASE WHEN end > 2 THEN end + 1 ELSE 0 END").expect("parses");
    assert_eq!(eval(&e, &scope), Ok(Value::Int(4)));
}

/// What was refused for want of an expression still is.
#[test]
fn a_word_in_its_own_place_names_nothing() {
    for src in [
        "MATCH (n) RETURN ORDER BY n.k",
        "MATCH (n) RETURN n, ORDER BY n.k",
        "MATCH (n) RETURN n ORDER BY",
        "RETURN CASE WHEN true THEN END",
        "RETURN CASE WHEN true THEN 1 ELSE END",
        "RETURN CASE END",
        "MATCH (n) WHERE CONTAINS 'a' RETURN n",
        "RETURN contains('abc', 'b')",
    ] {
        assert!(parse_any(src).is_err(), "`{src}` parses");
    }
}

/// A server's reader tells a write from a read by where the words of the
/// clauses stand. The words that name a variable do not mislead it, and those
/// that would name none.
#[test]
fn a_write_after_such_a_name_is_told_for_a_write() {
    for (src, does) in [
        ("MATCH (n) WITH n, 1 AS end WITH n, end SET n.k = 1", ClausesDo::Write),
        ("MATCH (n) WITH n, n.k AS desc ORDER BY desc SET n.k = 1", ClausesDo::Write),
        ("MATCH (order) DELETE order", ClausesDo::Write),
        ("MATCH (order)-->(end) RETURN order, end", ClausesDo::Read),
    ] {
        parse_any(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
        assert_eq!(what_its_clauses_do(src), does, "`{src}`");
    }
    for word in ["with", "limit", "skip", "set", "where", "and", "return", "match", "case", "not", "null", "true"] {
        let src = format!("MATCH ({word}) RETURN 1 AS one");
        assert!(parse_any(&src).is_err(), "a word that tells a write from a read named a variable: `{src}`");
    }
}
