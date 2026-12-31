//! A word of the language that begins a clause or stands before an operand names no node
//! and no relationship as it stands, and the refusal says how it does: in backticks. As an
//! alias it is taken as it is. (A sort's words and `END` need none:
//! `a_sorts_words_and_end_name_a_variable`.)

use engram_cypher::parse_statement;

fn refused(src: &str) -> String {
    match parse_statement(src) {
        Ok(_) => panic!("`{src}` parses"),
        Err(e) => e.to_string(),
    }
}

fn parses(src: &str) {
    parse_statement(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
}

#[test]
fn a_refusal_says_what_to_write() {
    for (src, says) in [
        ("MATCH (set:Station) RETURN 1 AS one", "SET is a word of the language: to name a variable so, write it in backticks, `set`"),
        ("CREATE (Set:Station {name: 'A'})", "write it in backticks, `Set`"),
        ("MATCH (match) RETURN 1 AS one", "write it in backticks, `match`"),
        ("MATCH (union {k: 1}) RETURN 1 AS one", "write it in backticks, `union`"),
        ("MATCH (a)-[skip:NEXT]->(b) RETURN a", "write it in backticks, `skip`"),
        ("MATCH (a)-->(limit) RETURN a", "write it in backticks, `limit`"),
    ] {
        let words = refused(src);
        assert!(words.contains(says), "`{src}`: {words}");
        assert!(words.contains("closing a"), "`{src}`: what was wanted is said as well: {words}");
    }
}

/// Only there: where the word is no name, nothing is said of names.
#[test]
fn a_word_elsewhere_is_refused_as_it_was() {
    for src in ["MATCH (a order) RETURN a", "MATCH (a:Station order) RETURN a", "MATCH (a)-[r desc]->(b) RETURN a", "RETURN limit"] {
        let words = refused(src);
        assert!(!words.contains("backticks"), "`{src}`: {words}");
    }
}

#[test]
fn what_parsed_parses() {
    for src in [
        "MATCH (`asc`:Station) RETURN `asc`.name AS name",
        "MATCH (a)-[`desc`:NEXT]->(`order`) RETURN `order`",
        "WITH 1 AS order RETURN `order` AS n",
        "WITH 1 AS asc RETURN `asc` AS n",
        "WITH 1 AS count RETURN count AS n",
        "MATCH (:Order {end: 1})-[:IN]->(b:Set) RETURN b",
        "MATCH (WHERE 1 = 1) RETURN 1 AS one",
        "MATCH (a) WHERE (NOT a.x) RETURN a",
        "MATCH (a) WHERE (CASE WHEN a.x THEN true ELSE false END) RETURN a",
    ] {
        parses(src);
    }
}
