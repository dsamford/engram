//! A*, called from a session of the embedded library by the name the catalogue
//! gives it: a route between two places comes back with what it cost to each
//! node on the way. The other algorithms are called name by name in
//! `every_procedure_answers_through_the_library.rs`.

use engram::{Database, Options, Row, Session, Value};

fn answer(s: &mut Session, text: &str) -> Vec<Vec<Value>> {
    s.run(text, ())
        .unwrap_or_else(|e| panic!("`{text}`: {e}"))
        .into_result_set()
        .into_rows()
        .map(Row::into_values)
        .collect()
}

/// Two roads from s to t: over m, 1 + 1, and straight, 5.
#[test]
fn a_route_over_places_is_the_cheapest() {
    let db = Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens");
    let mut s = db.session().expect("a session");
    answer(
        &mut s,
        "CREATE (s:Stop {name: 's', lat: 0.0, lon: 0.0}), (m:Stop {name: 'm', lat: 1.0, lon: 1.0}), \
                (t:Stop {name: 't', lat: 0.0, lon: 2.0}), \
                (s)-[:WAY {w: 1.0}]->(m), (m)-[:WAY {w: 1.0}]->(t), (s)-[:WAY {w: 5.0}]->(t)",
    );
    let got = answer(
        &mut s,
        "MATCH (s:Stop {name: 's'}), (t:Stop {name: 't'}) \
         CALL engram.algo.astar.stream({nodeLabels: ['Stop'], relationshipTypes: ['WAY'], \
           relationshipWeightProperty: 'w', latitudeProperty: 'lat', longitudeProperty: 'lon', \
           sourceNode: id(s), targetNode: id(t)}) \
         YIELD index, totalCost, nodeIds, costs RETURN index, totalCost, size(nodeIds), costs[1]",
    );
    assert_eq!(got.len(), 1, "one route: {got:?}");
    assert_eq!((got[0][0].as_int(), got[0][1].as_float()), (Some(0), Some(2.0)), "{got:?}");
    assert_eq!((got[0][2].as_int(), got[0][3].as_float()), (Some(3), Some(1.0)), "{got:?}");
    db.close().expect("the database closes");
}
