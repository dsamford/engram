//! `engram.algo.astar.stream` answers the cheapest route, whatever unit the
//! weights are in and however the places lie; and reads a node's place with the
//! session's rights and the transaction's own writes.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("run `{q}`: {e}"))
}

fn refused(g: &Graph, q: &str) -> String {
    run(g, q).err().unwrap_or_else(|| panic!("`{q}` was answered"))
}

/// The call from stop `a` to stop `b`; `how` is the rest of its configuration.
fn call(a: i64, b: i64, how: &str) -> String {
    format!(
        "MATCH (a:Stop {{k: {a}}}), (b:Stop {{k: {b}}}) \
         CALL engram.algo.astar.stream({{nodeLabels: ['Stop'], sourceNode: id(a), targetNode: id(b), {how}}}) \
         YIELD totalCost, nodeIds, costs RETURN totalCost, nodeIds, costs"
    )
}

/// What [`call`] answers, each node of the route by its `k`.
fn route(g: &Graph, a: i64, b: i64, how: &str) -> Vec<Vec<Value>> {
    let mut got = rows(g, &call(a, b, how));
    let by_id = rows(g, "MATCH (n:Stop) RETURN id(n), n.k");
    for row in &mut got {
        let Value::List(ids) = &row[1] else { panic!("the route: {row:?}") };
        let stops: Vec<Value> = ids
            .iter()
            .map(|id| by_id.iter().find(|r| r[0] == *id).unwrap_or_else(|| panic!("no stop {id:?}"))[1].clone())
            .collect();
        row[1] = Value::List(stops.into());
    }
    got
}

const DEGREES: &str = "latitudeProperty: 'lat', longitudeProperty: 'lon'";

/// Three stops along the equator, a degree (111 km) apart, and a fourth off it:
///
/// ```text
///            3 (2 N, 1.5 E)
///          1 h /        \ 1 h
///   0 --2 h-- 1 --2 h-- 2 --2 h-- 4
/// ```
///
/// with 0 at 0 E, 1 at 1 E, 2 at 2 E and 4 at 3 E; the road over 3 goes from 0
/// to 4. Along the equator it is 6 hours, over 3 it is 2. In metres stop 1 is
/// nearer to 4 (223 km) than stop 3 is (278 km), and stop 2 nearer still: a
/// search that took metres for hours would go on along the equator, reach 4 at
/// 6 hours, and stop.
fn hours() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(
        &g,
        "CREATE (a:Stop {k: 0, lat: 0, lon: 0}), (b:Stop {k: 1, lat: 0, lon: 1}), (c:Stop {k: 2, lat: 0, lon: 2}), \
                (d:Stop {k: 3, lat: 2.0, lon: 1.5}), (e:Stop {k: 4, lat: 0, lon: 3}), \
                (a)-[:WAY {w: 2}]->(b), (b)-[:WAY {w: 2}]->(c), (c)-[:WAY {w: 2}]->(e), \
                (a)-[:WAY {w: 1}]->(d), (d)-[:WAY {w: 1}]->(e)",
    );
    g
}

fn ints(xs: &[i64]) -> Value {
    Value::List(xs.iter().map(|x| Value::Int(*x)).collect::<Vec<_>>().into())
}

fn floats(xs: &[f64]) -> Value {
    Value::List(xs.iter().map(|x| Value::Float(*x)).collect::<Vec<_>>().into())
}

#[test]
fn a_faster_road_the_long_way_round_is_found() {
    let g = hours();
    let how = format!("{DEGREES}, relationshipWeightProperty: 'w'");
    assert_eq!(
        route(&g, 0, 4, &how),
        vec![vec![Value::Float(2.0), ints(&[0, 3, 4]), floats(&[0.0, 1.0, 2.0])]],
        "two hours over stop 3"
    );
    // Unweighted, each relationship is one: two against three.
    assert_eq!(route(&g, 0, 4, DEGREES)[0][1], ints(&[0, 3, 4]));
    // Where it starts, it is; and no arrow leads back.
    assert_eq!(route(&g, 1, 1, &how), vec![vec![Value::Float(0.0), ints(&[1]), floats(&[0.0])]]);
    assert!(rows(&g, &call(4, 0, &how)).is_empty(), "no route is no row");
}

/// A hundred stops strewn over the Earth, each with three ways on, their costs
/// whole numbers that say nothing of the distance: against Dijkstra, which
/// `kShortestPaths` with `k: 1` is, over places given as degrees, as points on
/// the Earth and as points on a plane.
#[test]
fn it_costs_what_dijkstras_costs() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(
        &g,
        "UNWIND range(0, 99) AS k WITH k, (k * 37) % 120 - 60 AS lat, (k * 53) % 300 - 150 AS lon \
         CREATE (:Stop {k: k, lat: lat, lon: lon, spot: point({latitude: lat, longitude: lon}), \
                        flat: point({x: lon, y: lat})})",
    );
    rows(
        &g,
        "UNWIND range(0, 99) AS k UNWIND [1, 7, 13] AS d MATCH (a:Stop {k: k}), (b:Stop {k: (k + d) % 100}) \
         CREATE (a)-[:WAY {w: (k * 31 + d * 17) % 23 + 1}]->(b)",
    );
    let mut told = 0;
    for (a, b) in [(0, 50), (3, 99), (42, 41), (77, 12), (98, 60), (15, 14)] {
        for orientation in ["NATURAL", "UNDIRECTED"] {
            let with = format!("relationshipWeightProperty: 'w', orientation: '{orientation}'");
            let dijkstra = rows(
                &g,
                &format!(
                    "MATCH (a:Stop {{k: {a}}}), (b:Stop {{k: {b}}}) CALL engram.algo.kShortestPaths.stream({{\
                     nodeLabels: ['Stop'], sourceNode: id(a), targetNode: id(b), {with}}}) \
                     YIELD totalCost RETURN totalCost"
                ),
            );
            assert_eq!(dijkstra.len(), 1, "{a} to {b}: the ways go round, so there is a route");
            for places in [DEGREES, "pointProperty: 'spot'", "pointProperty: 'flat'"] {
                let got = rows(&g, &call(a, b, &format!("{places}, {with}")));
                assert_eq!(got.len(), 1, "{a} to {b}, {orientation}, {places}");
                assert_eq!(got[0][0], dijkstra[0][0], "{a} to {b}, {orientation}, {places}");
                told += 1;
            }
        }
    }
    assert_eq!(told, 36);
}

/// Over a projection built from rows: the weights are the statement's, the
/// places the nodes'. Each way costs ten, less the one over stop 3 that is
/// made dear: along the equator is 30, over 3 is 10 + 100.
#[test]
fn it_runs_over_a_projection_built_from_rows() {
    let g = hours();
    let got = rows(
        &g,
        &format!(
            "MATCH (a:Stop)-[:WAY]->(b:Stop) \
             WITH collect({{source: id(a), target: id(b), weight: CASE a.k WHEN 3 THEN 100 ELSE 10 END}}) AS edges \
             CALL engram.algo.project({{name: 'ways', nodeLabels: ['Stop'], edges: edges}}) YIELD projection \
             MATCH (s:Stop {{k: 0}}), (t:Stop {{k: 4}}) \
             CALL engram.algo.astar.stream({{projection: projection, sourceNode: id(s), targetNode: id(t), {DEGREES}}}) \
             YIELD totalCost, costs RETURN totalCost, costs"
        ),
    );
    assert_eq!(got, vec![vec![Value::Float(30.0), floats(&[0.0, 10.0, 20.0, 30.0])]]);
}

/// A node without a place, and one whose latitude is past a pole, are refused
/// by id and by what they lack. In a transaction that gives the node one, the
/// call reads it; and the graph does not have it after.
#[test]
fn a_node_that_is_nowhere_is_refused_by_name() {
    let g = hours();
    rows(&g, "CREATE (:Stop {k: 5})");
    let e = refused(&g, &call(0, 4, DEGREES));
    assert!(e.contains("has no place") && e.contains("`lat`") && e.contains("`lon`"), "{e}");

    g.begin_txn().expect("begin");
    rows(&g, "MATCH (n:Stop {k: 5}) SET n.lat = 10, n.lon = 10");
    assert_eq!(route(&g, 0, 4, DEGREES)[0][1], ints(&[0, 3, 4]), "its own writes are read");
    g.rollback_txn();
    refused(&g, &call(0, 4, DEGREES));

    rows(&g, "MATCH (n:Stop {k: 5}) SET n.lat = 90.5, n.lon = 10");
    let e = refused(&g, &call(0, 4, DEGREES));
    assert!(e.contains("has no place") && !e.contains("90.5"), "the value is not told: {e}");
}

/// More stops than the search reads the places of at once: each has its own.
/// They lie in a row, and the last alone holds no place.
#[test]
fn a_place_is_read_for_each_of_many_nodes() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "UNWIND range(0, 8999) AS k CREATE (:Stop {k: k, lat: 0, lon: k / 100.0})");
    rows(&g, "MATCH (a:Stop {k: 4000}), (b:Stop {k: 8999}), (c:Stop {k: 1}) CREATE (a)-[:WAY]->(b), (b)-[:WAY]->(c)");
    assert_eq!(rows(&g, &call(4000, 1, DEGREES))[0][0], Value::Float(2.0));
    rows(&g, "MATCH (n:Stop {k: 8999}) REMOVE n.lon");
    let last = rows(&g, "MATCH (n:Stop {k: 8999}) RETURN id(n)");
    let e = refused(&g, &call(4000, 1, DEGREES));
    let Value::Int(id) = last[0][0] else { panic!("an id: {last:?}") };
    assert!(e.contains(&format!("node {id} has no place")), "{e}");
}

/// Points of two systems have no distance between them.
#[test]
fn points_of_two_systems_are_refused() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "CREATE (:Stop {k: 0, p: point({x: 1, y: 2})})-[:WAY]->(:Stop {k: 1, p: point({longitude: 1, latitude: 2})})");
    let e = refused(&g, &call(0, 1, "pointProperty: 'p'"));
    assert!(e.contains("two coordinate systems"), "{e}");
}

/// The properties a place is read from are held to the session as a weight is.
#[test]
fn a_place_the_session_may_not_read_is_refused() {
    let g = hours();
    let scope = |denied: &str| AccessScope { denied_props: [denied.to_string()].into(), ..AccessScope::default() };
    for denied in ["lat", "lon"] {
        let e = with_access(Some(Arc::new(scope(denied))), || refused(&g, &call(0, 4, DEGREES)));
        assert!(e.contains(&format!("`{denied}` is not readable by this session")), "{e}");
    }
    let e = with_access(Some(Arc::new(scope("spot"))), || refused(&g, &call(0, 4, "pointProperty: 'spot'")));
    assert!(e.contains("`spot` is not readable by this session"), "whether or not a node has one: {e}");
    let open = with_access(Some(Arc::new(scope("w"))), || rows(&g, &call(0, 4, DEGREES)));
    assert_eq!(open.len(), 1, "the control: another property is denied");
}

/// Places named by halves, twice or not at all, given to another algorithm, or
/// weights no route can be measured by.
#[test]
fn a_call_that_cannot_mean_anything_is_refused_by_name() {
    let g = hours();
    for (how, names) in [
        ("latitudeProperty: 'lat'", "one of them is lacking"),
        ("longitudeProperty: 'lon'", "one of them is lacking"),
        ("latitudeProperty: 'lat', longitudeProperty: 'lon', pointProperty: 'p'", "cannot be combined"),
        ("pointProperty: 'p', latitudeProperty: 'lat'", "cannot be combined"),
        ("relationshipTypes: ['WAY']", "where the nodes are"),
    ] {
        let e = refused(&g, &call(0, 4, how));
        assert!(e.contains(names), "{how}: {e}");
    }
    let e = refused(&g, "CALL engram.algo.pageRank.stream({pointProperty: 'p'}) YIELD score RETURN score");
    assert!(e.contains("are engram.algo.astar.stream's"), "{e}");
    let e = refused(&g, &format!("CALL engram.algo.astar.stream({{{DEGREES}}}) YIELD index RETURN index"));
    assert!(e.contains("`sourceNode` and `targetNode`"), "{e}");

    rows(&g, "MATCH (:Stop {k: 2})-[r:WAY]->() SET r.w = -1");
    let e = refused(&g, &call(0, 4, &format!("{DEGREES}, relationshipWeightProperty: 'w'")));
    assert!(e.contains("has weight -1") && e.contains("none negative"), "{e}");
}
