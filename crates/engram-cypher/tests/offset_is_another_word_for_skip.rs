//! `OFFSET` is Neo4j's other word for `SKIP` (5.24), in every place a
//! projection takes one, and a name everywhere else.

use engram_cypher::parse_statement;

#[test]
fn offset_parses_to_what_skip_does() {
    for (offset, skip) in [
        ("MATCH (n) RETURN n.x AS x OFFSET 2", "MATCH (n) RETURN n.x AS x SKIP 2"),
        ("MATCH (n) RETURN n.x AS x ORDER BY x offset 2 LIMIT 3", "MATCH (n) RETURN n.x AS x ORDER BY x SKIP 2 LIMIT 3"),
        ("MATCH (n) WITH n OFFSET $o RETURN n", "MATCH (n) WITH n SKIP $o RETURN n"),
        ("MATCH (n) WITH n WHERE n.x > 1 OFFSET 2 RETURN n", "MATCH (n) WITH n WHERE n.x > 1 SKIP 2 RETURN n"),
    ] {
        assert_eq!(parse_statement(offset).expect(offset), parse_statement(skip).expect(skip), "`{offset}`");
    }
}

#[test]
fn offset_is_still_a_name() {
    for src in [
        "MATCH (offset) RETURN offset",
        "MATCH (n) RETURN n.offset AS offset ORDER BY offset",
        "MATCH (n) WITH n.x AS offset RETURN offset OFFSET 1",
        "WITH {offset: 1} AS m RETURN m.offset",
    ] {
        parse_statement(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
    }
}

#[test]
fn it_takes_one_of_the_two_and_a_value() {
    for src in ["RETURN 1 AS x OFFSET", "RETURN 1 AS x SKIP 1 OFFSET 1", "RETURN 1 AS x LIMIT 1 OFFSET 1"] {
        assert!(parse_statement(src).is_err(), "`{src}`");
    }
}
