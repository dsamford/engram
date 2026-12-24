//! The columnar lane answers a subquery as the general path does (ledger
//! L-2443).
//!
//! The lane judged what an expression reads by its free variables, which do
//! not look inside an `EXISTS`, a `COUNT`, a pattern predicate or a pattern
//! comprehension, and took that as a proof of scope:
//!
//! - after a `WITH` dropped the scanned variable, a subquery naming it reads
//!   a new variable, and the lane lifted the subquery's pattern into a probe
//!   of the scanned node: `MATCH (c:Crate) WITH c.n AS n RETURN n, EXISTS {
//!   (c)-[:STOWED_IN]->() }` answered for each crate, false for the one not
//!   stowed, where every row is true while any crate is stowed;
//! - a fold's grouping key whose pattern starts from a name of its own, and a
//!   final projection after an aggregating `WITH` holding a subquery, were
//!   evaluated with no graph and refused, "COUNT {} requires a graph
//!   context".
//!
//! Each is asked in every lane, against its answer worked out by hand, beside
//! a control the lane keeps: the same subquery where the variable is in
//! scope.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

fn node(g: &Graph, label: &str, n: i64) -> u64 {
    g.create_node(&[label.to_string()], &BTreeMap::from([("n".to_string(), Value::Int(n))])).expect("node")
}

/// Pilots 0 to 2, crates 0 to 3 and depots 1, 10 and 11.
/// - HAULS: pilot 0 crates 0 and 1, pilot 1 crate 2, pilot 2 crate 3.
/// - STOWED_IN: crate 0 in depot 10, crate 1 in depot 1, crate 2 in depot 11;
///   crate 3 is not stowed.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let pilots: Vec<u64> = (0..3).map(|p| node(&g, "Pilot", p)).collect();
    let crates: Vec<u64> = (0..4).map(|c| node(&g, "Crate", c)).collect();
    let depots: BTreeMap<i64, u64> = [1, 10, 11].into_iter().map(|n| (n, node(&g, "Depot", n))).collect();
    for (p, c) in [(0, 0), (0, 1), (1, 2), (2, 3)] {
        g.create_rel(pilots[p], "HAULS", crates[c], &none).expect("hauls");
    }
    for (c, d) in [(0, 10), (1, 1), (2, 11)] {
        g.create_rel(crates[c], "STOWED_IN", depots[&d], &none).expect("stowed");
    }
    g
}

/// One lane a statement may be claimed by before the matcher sees it.
#[derive(Clone, Copy, Debug)]
struct Lane {
    columnar: bool,
    count_fold: bool,
    /// A 4-wide executor, with every row set split across it.
    wide: bool,
    bind_at_the_breaker: bool,
    late_projection: bool,
}

/// Every lane: each switch on and off.
const LANES: [Lane; 32] = {
    let first = Lane {
        columnar: true,
        count_fold: true,
        wide: false,
        bind_at_the_breaker: true,
        late_projection: true,
    };
    let mut out = [first; 32];
    let mut m = 0;
    while m < 32 {
        out[m] = Lane {
            columnar: m & 1 == 0,
            count_fold: m & 2 == 0,
            wide: m & 4 != 0,
            bind_at_the_breaker: m & 8 == 0,
            late_projection: m & 16 == 0,
        };
        m += 1;
    }
    out
};

fn in_lane(g: &Graph, lane: Lane) {
    g.set_columnar_scans(lane.columnar);
    g.set_chain_count_fold(lane.count_fold);
    if lane.wide {
        g.set_exec(Some(Arc::new(TestExec(4))));
        g.set_parallel_min_rows(1);
    }
    g.set_bind_at_the_breaker(lane.bind_at_the_breaker);
    g.set_late_projection(lane.late_projection);
}

fn show(v: &Value) -> String {
    match v {
        Value::Int(i) => i.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".into(),
        other => format!("{other:?}"),
    }
}

/// Asks `src` in every lane, each on a graph of its own, against `want`: the
/// rows' values joined by `|`, the rows by `; `, sorted first with `sorted`.
fn asked_in_every_lane(what: &str, src: &str, want: &str, sorted: bool) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    for lane in LANES {
        let g = estate();
        in_lane(&g, lane);
        let rows = run_query(&g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("{what}, {lane:?}: {src}: {e}")).rows;
        let mut got: Vec<String> = rows
            .iter()
            .map(|row| row.iter().map(show).collect::<Vec<_>>().join("|"))
            .collect();
        if sorted {
            got.sort();
        }
        assert_eq!(got.join("; "), want, "{what}, {lane:?}: {src}");
    }
}

/// A NAME A WITH DROPPED IS NEW INSIDE A SUBQUERY after it: three of the four
/// crates are stowed, so `EXISTS { (c)-[:STOWED_IN]->() }` over a new `c` is
/// true on every row, and `COUNT` of it is 3. The lane lifted the pattern
/// into a probe of each scanned crate, which crate 3 fails. Asked in the
/// final projection, in its ORDER BY (ascending, so the crate the probe
/// counts 0 would lead), in a later WITH, in an UNWIND, in a later WITH's
/// WHERE, and in the WHERE of an aggregating WITH, which the inputs do not
/// reach.
#[test]
fn a_subquery_naming_a_variable_a_with_dropped_reads_a_new_one() {
    let all = "0|true; 1|true; 2|true; 3|true";
    for (what, src, want) in [
        ("the projection", "MATCH (c:Crate) WITH c.n AS n RETURN n, EXISTS { (c)-[:STOWED_IN]->() } AS s ORDER BY n", all),
        (
            "the projection, paged",
            "MATCH (c:Crate) WITH c.n AS n RETURN n, EXISTS { (c)-[:STOWED_IN]->() } AS s ORDER BY n LIMIT 5",
            all,
        ),
        (
            "the ORDER BY",
            "MATCH (c:Crate) WITH c.n AS n RETURN n ORDER BY COUNT { (c)-[:STOWED_IN]->() } ASC, n ASC LIMIT 2",
            "0; 1",
        ),
        (
            "a later WITH",
            "MATCH (c:Crate) WITH c.n AS n WITH n, COUNT { (c)-[:STOWED_IN]->() } AS k RETURN n, k ORDER BY n",
            "0|3; 1|3; 2|3; 3|3",
        ),
        (
            "an UNWIND",
            "MATCH (c:Crate) WITH c.n AS n UNWIND [EXISTS { (c)-[:STOWED_IN]->() }] AS s RETURN n, s ORDER BY n",
            all,
        ),
        (
            "a later WITH's WHERE",
            "MATCH (c:Crate) WITH c.n AS n WITH n WHERE EXISTS { (c)-[:STOWED_IN]->() } RETURN n ORDER BY n",
            "0; 1; 2; 3",
        ),
        (
            "an aggregating WITH's WHERE",
            "MATCH (c:Crate) WITH c.n % 2 AS k, count(*) AS m WHERE EXISTS { (c)-[:STOWED_IN]->() } RETURN k, m ORDER BY k",
            "0|2; 1|2",
        ),
    ] {
        asked_in_every_lane(what, src, want, false);
    }
}

/// THE CONTROLS: where the scanned variable is in scope the subquery reads
/// the row's, and the lane keeps it. Crates 0, 1 and 2 are stowed. A WITH's
/// WHERE sees the WITH's inputs (openCypher TCK WithWhere7), so the crate it
/// dropped is still the row's there.
#[test]
fn a_subquery_naming_the_variable_in_scope_reads_the_rows() {
    for (what, src, want) in [
        (
            "the projection",
            "MATCH (c:Crate) RETURN c.n AS n, EXISTS { (c)-[:STOWED_IN]->() } AS s ORDER BY n",
            "0|true; 1|true; 2|true; 3|false",
        ),
        (
            "a WITH carrying it",
            "MATCH (c:Crate) WITH c, c.n AS n RETURN n, EXISTS { (c)-[:STOWED_IN]->() } AS s ORDER BY n",
            "0|true; 1|true; 2|true; 3|false",
        ),
        (
            "the WITH's own WHERE",
            "MATCH (c:Crate) WITH c.n AS n WHERE EXISTS { (c)-[:STOWED_IN]->() } RETURN n ORDER BY n",
            "0; 1; 2",
        ),
        (
            "a grouping key",
            "MATCH (c:Crate) RETURN COUNT { (c)-[:STOWED_IN]->() } AS stows, count(*) AS n",
            "0|1; 1|3",
        ),
    ] {
        asked_in_every_lane(what, src, want, true);
    }
}

/// A SUBQUERY THE LANE CANNOT LIFT IS THE GENERAL PATH'S: a fold's grouping
/// key whose pattern starts from a name of its own, over a scan and over a
/// hop, and a final projection after an aggregating WITH holding a COUNT,
/// over the name the WITH dropped (new there: 3) or over an alias alone (one
/// crate of each n). Each was refused, "COUNT {} requires a graph context".
#[test]
fn a_subquery_the_lane_cannot_lift_is_answered_with_the_graph() {
    for (what, src, want) in [
        (
            "a scan's grouping key",
            "MATCH (c:Crate) RETURN COUNT { (d:Depot)<-[:STOWED_IN]-(c) } AS stows, count(*) AS n",
            "0|1; 1|3",
        ),
        (
            "a hop's grouping key",
            "MATCH (a:Pilot)-[:HAULS]->(b:Crate) RETURN COUNT { (d:Depot)<-[:STOWED_IN]-(b) } AS s, count(*) AS n",
            "0|1; 1|3",
        ),
        (
            "the final projection, a dropped name",
            "MATCH (c:Crate) WITH c.n % 2 AS k, count(*) AS n RETURN k, n, COUNT { (c)-[:STOWED_IN]->() } AS m",
            "0|2|3; 1|2|3",
        ),
        (
            "the final projection, an alias alone",
            "MATCH (c:Crate) WITH c.n % 2 AS k, count(*) AS n RETURN k, n, COUNT { (x:Crate {n: k}) } AS m",
            "0|2|1; 1|2|1",
        ),
        (
            "a hop's final projection",
            "MATCH (a:Pilot)-[:HAULS]->(b:Crate) WITH a.n AS p, count(*) AS n RETURN p, n, COUNT { (b)-[:STOWED_IN]->() } AS m",
            "0|2|3; 1|1|3; 2|1|3",
        ),
    ] {
        asked_in_every_lane(what, src, want, true);
    }
}
