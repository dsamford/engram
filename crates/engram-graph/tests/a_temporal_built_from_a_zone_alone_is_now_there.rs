//! A temporal value built from a zone alone is the current instant in that
//! zone (ledger L-2668), as Neo4j documents `date({timezone: …})`,
//! `time({timezone: …})`, `localtime`, `localdatetime` and `datetime` with
//! one: the statement's clock, converted to the zone, of the type asked for,
//! in each clock form. It was built from the map's fields alone: 1970-01-01
//! in the zone, whatever the clock read.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query, with_statement_clock};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The statement's clock here: 2023-11-14T22:13:20.123Z, which is
/// 2023-11-15T00:13:20.123 at +02:00 and 2023-11-14T17:13:20.123 at -05:00.
const AT: i64 = 1_700_000_000_123;

fn one(g: &Graph, q: &str) -> Value {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    let rows = with_statement_clock(Some(AT), || run_query(g, &stmt, BTreeMap::new()))
        .unwrap_or_else(|e| panic!("{q}: {e:?}"))
        .rows;
    rows.first().and_then(|r| r.first()).cloned().unwrap_or_else(|| panic!("{q}: no value"))
}

#[test]
fn a_temporal_from_a_zone_alone_is_the_statements_now_in_that_zone() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for (q, want) in [
        // datetime: the instant itself, and its wall clock in the zone.
        ("RETURN datetime({timezone: '+02:00'}).epochMillis", Value::Int(AT)),
        ("RETURN datetime({timezone: '+02:00'}).day", Value::Int(15)),
        ("RETURN datetime({timezone: '+02:00'}).hour", Value::Int(0)),
        ("RETURN datetime({timezone: '+02:00'}).offset", Value::Str("+02:00".into())),
        ("RETURN datetime({timezone: '-05:00'}).hour", Value::Int(17)),
        ("RETURN datetime.transaction({timezone: '+02:00'}).epochMillis", Value::Int(AT)),
        ("RETURN datetime.statement({timezone: '+02:00'}).hour", Value::Int(0)),
        ("RETURN datetime.realtime({timezone: '-05:00'}).day", Value::Int(14)),
        // date: the zone's date, which is the next day at +02:00.
        ("RETURN date({timezone: '+02:00'}).day", Value::Int(15)),
        ("RETURN date({timezone: '-05:00'}).day", Value::Int(14)),
        ("RETURN date.statement({timezone: '+02:00'}).month", Value::Int(11)),
        // time: the zone's time of day, with its offset.
        ("RETURN time({timezone: '+02:00'}).hour", Value::Int(0)),
        ("RETURN time({timezone: '+02:00'}).minute", Value::Int(13)),
        ("RETURN time({timezone: '+02:00'}).millisecond", Value::Int(123)),
        ("RETURN time({timezone: '+02:00'}).offset", Value::Str("+02:00".into())),
        ("RETURN time.transaction({timezone: '-05:00'}).hour", Value::Int(17)),
        // localtime and localdatetime: the zone's wall clock, with no zone.
        ("RETURN localtime({timezone: '+02:00'}).hour", Value::Int(0)),
        ("RETURN localtime.realtime({timezone: '-05:00'}).hour", Value::Int(17)),
        ("RETURN localdatetime({timezone: '+02:00'}).day", Value::Int(15)),
        ("RETURN localdatetime({timezone: '+02:00'}).hour", Value::Int(0)),
        ("RETURN localdatetime({timezone: '-05:00'}).hour", Value::Int(17)),
    ] {
        assert_eq!(one(&g, q), want, "{q}");
    }
}
