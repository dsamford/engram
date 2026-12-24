//! A hub's adjacency is expanded from a small first window, so a LIMIT
//! stops its hop after a few hundred entries (ledger L-2309).
//!
//! L-2233 expanded an adjacency of more than 4,096 entries a window at a
//! time, each window twice the last, and a LIMIT that filled stopped the hop
//! at the window it was in; but the first window was itself 4,096 entries.
//! An application's entity expansion caps its second hop
//! at 200 distinct ends: in process, on main 401, one candidate beside hubs
//! bound 4,102 lean relationships to give 202 ends. The first window is now
//! 256 entries and each after it twice the last, as before.
//!
//! Held here: a LIMIT of five under a hub of 10,000 binds at most the first
//! window; the expansion under both of an application's caps binds at most the
//! windows its cap reaches (256 for 200 ends; 256, 512 and 1,024 for 1,000)
//! at each candidate; every entry of the hub is still expanded once where
//! nothing stops it; and every answer is what the statement answers with
//! the windows switched off, with adjacency tables and without.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const WINDOWED: &str = "interp.a hop expanded a large adjacency a window at a time";
const LEAN: &str = "interp.matcher bound a lean relationship";

/// The documents that mention the hub.
const MENTIONS: i64 = 10_000;
/// The first window of a large adjacency (`HOP_WINDOW_FIRST`).
const FIRST: u64 = 256;

fn counted(g: &Graph, src: &str, p: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, p));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    counted(g, src, BTreeMap::new()).0
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Two hundred entities and a hub. Ten thousand documents each mention the
/// hub, and the first twenty each mention four entities no other document
/// does. With `tables` an adjacency table is built at its first probe.
fn estate(tables: bool, windowed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_degree_table_after(if tables { 0 } else { u64::MAX });
    g.set_windowed_expansion(windowed);
    run(&g, "UNWIND range(0, 199) AS i CREATE (:Entity {k: i})");
    run(&g, "CREATE (:Entity {k: 1000})");
    for lo in (0..MENTIONS).step_by(5_000) {
        run(
            &g,
            &format!(
                "MATCH (h:Entity {{k: 1000}}) UNWIND range({lo}, {}) AS i CREATE (:Doc {{k: i}})-[:DRIFTS_TO]->(h)",
                lo + 4_999
            ),
        );
    }
    run(&g, "MATCH (d:Doc) WHERE d.k < 20 UNWIND range(1, 4) AS j MATCH (e:Entity {k: d.k * 4 + j}) CREATE (d)-[:DRIFTS_TO]->(e)");
    g
}

const EXPANSION: &str = "UNWIND $eids AS eid
       MATCH (n) WHERE elementId(n) = eid
       CALL {
         WITH n
         MATCH (n)-[r1]-(hop1)
         WHERE type(r1) IN $relTypes
         WITH r1, hop1 LIMIT toInteger($degreeCap)
         RETURN collect(DISTINCT hop1) AS hop1s, count(DISTINCT hop1) AS hop1Count
       }
       CALL {
           WITH n, hop1s
           UNWIND hop1s AS h1
           MATCH (h1)-[r2]-(hop2)
           WHERE type(r2) IN $relTypes AND hop2 <> n
           WITH DISTINCT hop2 LIMIT toInteger($hop2Cap)
           RETURN count(hop2) AS hop2Count
         }
       RETURN hop1Count, hop2Count";

/// An application's parameters: twelve types, its caps as the driver sends
/// them (floats), and the twenty candidates.
fn expansion_params(g: &Graph, degree: f64, hop2: f64) -> BTreeMap<String, Value> {
    let list = |xs: &[&str]| Value::List(xs.iter().map(|x| Value::Str((*x).into())).collect::<Vec<_>>().into());
    let eids = run(g, "MATCH (d:Doc) WHERE d.k < 20 RETURN collect(elementId(d))");
    BTreeMap::from([
        ("eids".to_string(), eids[0][0].clone()),
        (
            "relTypes".to_string(),
            list(&[
                "BLOOMS_IN_GRAFTS_ONTO", "PASTURES", "DRIFTS_TO", "ABOUT", "BRANCHES_TO", "BLOOMS_IN", "SOARS_OVER", "KNOWN_CONTACT",
                "ATTENDED", "INVITED", "HAS_EMAIL", "BLOOMS_IN_FORAGES_IN",
            ]),
        ),
        ("degreeCap".to_string(), Value::Float(degree)),
        ("hop2Cap".to_string(), Value::Float(hop2)),
    ])
}

/// A LIMIT OF FIVE under the hub binds the first window at most.
#[test]
fn a_limit_under_a_hub_binds_its_first_window_at_most() {
    let limited = "MATCH (h:Entity {k: 1000}) CALL { WITH h MATCH (h)<-[r:DRIFTS_TO]-(d) WITH r, d LIMIT 5 \
                   RETURN count(r) AS n, count(DISTINCT d) AS ds } RETURN n, ds";
    for tables in [true, false] {
        let (subject, oracle) = (estate(tables, true), estate(tables, false));
        let (rows, c) = counted(&subject, limited, BTreeMap::new());
        assert_eq!(rows, [vec![Value::Int(5), Value::Int(5)]], "tables {tables}");
        assert_eq!(count(&c, WINDOWED), 1, "tables {tables}: {c:#?}");
        assert!(count(&c, LEAN) <= FIRST, "tables {tables}: {} relationships bound for five rows", count(&c, LEAN));
        assert_eq!(run(&oracle, limited), rows, "tables {tables}");
    }
}

/// THE APPLICATION'S EXPANSION binds at each candidate the windows its cap
/// reaches: the first alone for 200 ends, the first three for 1,000; and it
/// answers what it answers with the windows off.
#[test]
fn the_entity_expansion_binds_the_windows_its_cap_reaches() {
    for tables in [true, false] {
        let (subject, oracle) = (estate(tables, true), estate(tables, false));
        for (degree, hop2, windows) in [(50.0, 200.0, FIRST), (200.0, 1_000.0, FIRST + 2 * FIRST + 4 * FIRST)] {
            let p = expansion_params(&subject, degree, hop2);
            let (rows, c) = counted(&subject, EXPANSION, p);
            assert_eq!(rows.len(), 20, "tables {tables}, cap {hop2}");
            for row in &rows {
                assert_eq!(row, &vec![Value::Int(5), Value::Int(hop2 as i64)], "tables {tables}, cap {hop2}");
            }
            // Each candidate binds its own five relationships, its four
            // entities' one each, and the hub's windows its cap reaches.
            let bound = count(&c, LEAN);
            assert!(bound <= 20 * (windows + 16), "tables {tables}, cap {hop2}: {bound} relationships bound: {c:#?}");
            let (orows, _) = counted(&oracle, EXPANSION, expansion_params(&oracle, degree, hop2));
            assert_eq!(rows, orows, "tables {tables}, cap {hop2}");
        }
    }
}

/// WHERE NOTHING STOPS IT every entry of the hub is expanded once, through
/// as many windows as it takes.
#[test]
fn every_entry_of_a_hub_is_expanded_once_where_nothing_stops_it() {
    let all = "MATCH (h:Entity {k: 1000}) CALL { WITH h MATCH (h)<-[r:DRIFTS_TO]-(d) RETURN count(r) AS n, \
               count(DISTINCT d) AS ds, min(d.k) AS lo, max(d.k) AS hi } RETURN n, ds, lo, hi";
    for tables in [true, false] {
        let (rows, c) = counted(&estate(tables, true), all, BTreeMap::new());
        assert_eq!(
            rows,
            [vec![Value::Int(MENTIONS), Value::Int(MENTIONS), Value::Int(0), Value::Int(MENTIONS - 1)]],
            "tables {tables}"
        );
        assert_eq!(count(&c, WINDOWED), 1, "tables {tables}: {c:#?}");
    }
}
