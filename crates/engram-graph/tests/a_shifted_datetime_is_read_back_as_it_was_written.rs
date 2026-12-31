//! A datetime in a named zone with a duration added is the same value before it
//! is stored and after: its offset is taken from its zone as it is read, so one
//! stored with the offset of another season came back an hour out.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e}")).rows
}

#[test]
fn a_shifted_datetime_is_read_back_as_it_was_written() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for (k, (made, want)) in [
        ("datetime('2026-01-15T12:00:00[Europe/Paris]') + duration('P6M')", "2026-07-15T12:00:00+02:00[Europe/Paris]"),
        ("datetime('2026-10-31T12:00:00[America/New_York]') + duration('P1D')", "2026-11-01T12:00:00-05:00[America/New_York]"),
        ("datetime.truncate('year', datetime('2026-07-01T12:00:00[Europe/Paris]'))", "2026-01-01T00:00:00+01:00[Europe/Paris]"),
    ]
    .iter()
    .enumerate()
    {
        let want = vec![vec![Value::Str((*want).into())]];
        assert_eq!(rows(&g, &format!("CREATE (n:At {{k: {k}, at: {made}}}) RETURN toString(n.at)")), want, "as it was made: {made}");
        assert_eq!(rows(&g, &format!("MATCH (n:At {{k: {k}}}) RETURN toString(n.at)")), want, "as it was stored: {made}");
        assert_eq!(rows(&g, &format!("MATCH (n:At {{k: {k}}}) WHERE n.at = {made} RETURN count(n)")), vec![vec![Value::Int(1)]], "{made}");
    }
}
