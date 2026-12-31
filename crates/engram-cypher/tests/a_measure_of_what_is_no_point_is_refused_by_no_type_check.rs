//! `point.distance()` AND `point.withinBBox()` of what is no point are not refused by the check of a statement's types,
//! written out or not: Neo4j 5.26.27 compiles them for a value of every kind in every place
//! (`tests/fixtures/neo4j-5.26.27-compile-verdicts.tsv`), whatever the functions' signatures say. They give null.

use std::collections::BTreeMap;

use engram_cypher::{parse_any, typecheck};

fn is_refused(e: &str) -> bool {
    let stmt = parse_any(&format!("MATCH (n:Shop) RETURN {e} AS v")).unwrap_or_else(|why| panic!("parse `{e}`: {why}"));
    typecheck::check(&stmt, &BTreeMap::new()).is_err()
}

#[test]
fn a_value_written_out_is_refused_no_more_than_another() {
    for e in [
        "point.distance('here', n.at)",
        "point.distance(n.at, 7)",
        "point.withinBBox(n.at, n.low, [1.5, 2.0])",
        "point.withinBBox(true, n.low, n.high)",
        "point.distance(n.at, {x: 1, y: 2})",
        "point.distance(date('2026-01-01'), n.at)",
        "point.distance(n.at, n.name)",
        "point.distance(n.at, null)",
        "point.distance(n.at, $here)",
        "point.distance(n.at, toString(7))",
        "point.distance(n.at, point({x: 1, y: 2}))",
        "point.withinBBox(n.at, n.low, point({x: 1, y: 2}))",
    ] {
        assert!(!is_refused(e), "refused, and Neo4j compiles it: `{e}`");
    }
    // The check does judge what stands inside: this is refused as it is anywhere.
    assert!(is_refused("point.distance(n.at, toUpper(1))"));
}
