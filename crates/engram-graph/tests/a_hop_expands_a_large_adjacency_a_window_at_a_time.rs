//! A fixed hop expands a large adjacency a window at a time (ledger L-2233).
//!
//! An application's entity expansion walks one hop out of each retrieval
//! candidate under a cap, and a second hop out of what the first reached
//! under another: `MATCH (n)-[r1]-(hop1) WHERE type(r1) IN $relTypes WITH
//! r1, hop1 LIMIT toInteger($degreeCap) ..` and `UNWIND hop1s AS h1 MATCH
//! (h1)-[r2]-(hop2) WHERE type(r2) IN $relTypes AND hop2 <> n WITH DISTINCT
//! hop2 LIMIT toInteger($hop2Cap) ..`, each in a `CALL {}`. On a loaded server it
//! ran to a 30 s reset on every run (2026-11-12: 25 runs, 752 s
//! in an hour, rss +72 to +415 MB a run on no meter) after its type filter
//! was folded into the hop. A hop pushed a frame for EVERY entry of its
//! start's adjacency before it completed one, so the caps stopped the
//! completions and none of the frames: every visit of a hub cost its degree.
//!
//! Held here: an adjacency of more than 4,096 entries is expanded a window
//! at a time, so the expansion binds a window of a hub and not its degree,
//! and a LIMIT stops a hop at its first window; every entry of a large
//! adjacency is still expanded once, with tables and without, in one
//! direction and in both, self-loops as they were, a transaction's own rows
//! among them; an adjacency within the window is visited as it was; and
//! every answer is what the statement answers with the windows switched off
//! (`Graph::set_windowed_expansion(false)`).

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const WINDOWED: &str = "interp.a hop expanded a large adjacency a window at a time";
const LEAN: &str = "interp.matcher bound a lean relationship";
const SERVED: &str = "graph.adjacency visit served by a table";

/// The documents that mention the hub, and those of them that also cite it.
const MENTIONS: i64 = 10_000;
const CITES: i64 = 2_000;
/// The entries a hop expands at once (`HOP_WINDOW`).
const WINDOW: u64 = 4_096;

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
/// hub, the last two thousand of them cite it too, and the first twenty
/// each mention four entities no other document does. With `tables` an
/// adjacency table is built at its first probe, so every row is a table's;
/// without, none ever is, and every row is read from the store.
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
    run(&g, &format!("MATCH (h:Entity {{k: 1000}}), (d:Doc) WHERE d.k >= {} CREATE (d)-[:MIGRATES_TO]->(h)", MENTIONS - CITES));
    g
}

const EXPANSION: &str = "UNWIND $eids AS eid
       MATCH (n) WHERE elementId(n) = eid
       CALL {
         WITH n
         MATCH (n)-[r1]-(hop1)
         WHERE type(r1) IN $relTypes
         WITH r1, hop1 LIMIT toInteger($degreeCap)
         RETURN collect(DISTINCT hop1) AS hop1s,
                count(DISTINCT hop1) AS hop1Count,
                coalesce(sum(CASE
                  WHEN type(r1) = 'BLOOMS_IN_GRAFTS_ONTO' THEN 1.5
                  WHEN type(r1) = 'PASTURES' THEN 1.2
                  WHEN type(r1) IN ['DRIFTS_TO','ABOUT'] THEN 1.0
                  WHEN type(r1) IN ['BRANCHES_TO','BLOOMS_IN'] THEN 0.8
                  ELSE 0.5
                END), 0.0) AS weightedConn
       }
       CALL {
           WITH n, hop1s
           UNWIND hop1s AS h1
           MATCH (h1)-[r2]-(hop2)
           WHERE type(r2) IN $relTypes AND hop2 <> n
           WITH DISTINCT hop2 LIMIT toInteger($hop2Cap)
           RETURN count(hop2) AS hop2Count
         }
       RETURN hop1Count, hop2Count, weightedConn";

/// An application's parameters: its twelve types, its two caps as the driver
/// sends them (floats), and the twenty candidates.
fn expansion_params(g: &Graph) -> BTreeMap<String, Value> {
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
        ("degreeCap".to_string(), Value::Float(200.0)),
        ("hop2Cap".to_string(), Value::Float(1000.0)),
    ])
}

/// An application's expansion binds a window of the hub at each of its
/// visits, not the hub's degree. FAILING FIRST is the arm with the windows
/// off, which is what main did: each of the twenty candidates reaches the
/// hub, and each visit bound a frame for every one of its 10,000 mentions.
#[test]
fn an_expansion_binds_a_window_of_a_hub_not_its_degree() {
    for tables in [true, false] {
        let (subject, oracle) = (estate(tables, true), estate(tables, false));
        let (rows, c) = counted(&subject, EXPANSION, expansion_params(&subject));
        // Five first hops (four entities and the hub), the second hop's cap
        // reached at the hub, five MENTIONS weighed 1.0 each.
        assert_eq!(rows, vec![vec![Value::Int(5), Value::Int(1000), Value::Float(5.0)]; 20], "tables {tables}");
        assert_eq!(count(&c, WINDOWED), 20, "tables {tables}: one visit of the hub a candidate: {c:#?}");
        assert!(
            count(&c, LEAN) <= 20 * (WINDOW + 16),
            "tables {tables}: {} relationships bound for twenty visits of the hub: {c:#?}",
            count(&c, LEAN)
        );
        assert_eq!(count(&c, SERVED) > 0, tables, "tables {tables}: {c:#?}");

        let (orows, oc) = counted(&oracle, EXPANSION, expansion_params(&oracle));
        assert_eq!(rows, orows, "tables {tables}");
        assert_eq!(count(&oc, WINDOWED), 0, "tables {tables}: {oc:#?}");
        assert!(
            count(&oc, LEAN) >= 20 * MENTIONS as u64,
            "the premise: tables {tables}: every mention of the hub is bound at each of twenty visits: {oc:#?}"
        );
    }
}

/// One hop out of the hub in a `CALL {}` under it, as an application writes
/// its hops: the hub's adjacency is the matcher's to expand.
fn under_the_hub(body: &str, returns: &str) -> String {
    format!("MATCH (h:Entity {{k: 1000}}) CALL {{ WITH h {body} }} RETURN {returns}")
}

/// EVERY ENTRY OF A LARGE ADJACENCY IS EXPANDED ONCE, in a window or not:
/// of any type, of one, of two, counted and distinct. And an adjacency
/// within the window (the hub's 2,000 citations) is visited as it was.
#[test]
fn every_entry_of_a_large_adjacency_is_expanded_once() {
    let cases: [(&str, String, Vec<Value>, u64); 4] = [
        (
            "of any type, in both directions",
            under_the_hub(
                "MATCH (h)-[r]-(d) RETURN count(r) AS n, count(DISTINCT d) AS ds, min(d.k) AS lo, max(d.k) AS hi",
                "n, ds, lo, hi",
            ),
            vec![Value::Int(MENTIONS + CITES), Value::Int(MENTIONS), Value::Int(0), Value::Int(MENTIONS - 1)],
            1,
        ),
        (
            "of one type, arriving",
            under_the_hub(
                "MATCH (h)<-[r:DRIFTS_TO]-(d) RETURN count(r) AS n, count(DISTINCT d) AS ds, min(d.k) AS lo, max(d.k) AS hi",
                "n, ds, lo, hi",
            ),
            vec![Value::Int(MENTIONS), Value::Int(MENTIONS), Value::Int(0), Value::Int(MENTIONS - 1)],
            1,
        ),
        (
            "of two types, with no relationship bound",
            under_the_hub(
                "MATCH (h)<-[:DRIFTS_TO|MIGRATES_TO]-(d) RETURN count(d) AS n, count(DISTINCT d) AS ds, sum(d.k) AS total",
                "n, ds, total",
            ),
            vec![
                Value::Int(MENTIONS + CITES),
                Value::Int(MENTIONS),
                Value::Int((0..MENTIONS).sum::<i64>() + (MENTIONS - CITES..MENTIONS).sum::<i64>()),
            ],
            1,
        ),
        (
            "an adjacency within the window",
            under_the_hub(
                "MATCH (h)<-[r:MIGRATES_TO]-(d) RETURN count(r) AS n, count(DISTINCT d) AS ds, min(d.k) AS lo, max(d.k) AS hi",
                "n, ds, lo, hi",
            ),
            vec![Value::Int(CITES), Value::Int(CITES), Value::Int(MENTIONS - CITES), Value::Int(MENTIONS - 1)],
            0,
        ),
    ];
    for tables in [true, false] {
        let (subject, oracle) = (estate(tables, true), estate(tables, false));
        for (what, src, want, windowed) in &cases {
            let (rows, c) = counted(&subject, src, BTreeMap::new());
            assert_eq!(rows.as_slice(), std::slice::from_ref(want), "tables {tables}: {what}");
            assert_eq!(count(&c, WINDOWED), *windowed, "tables {tables}: {what}: {c:#?}");
            let (orows, oc) = counted(&oracle, src, BTreeMap::new());
            assert_eq!(rows, orows, "tables {tables}: {what}");
            assert_eq!(count(&oc, WINDOWED), 0, "tables {tables}: {what}: {oc:#?}");
        }
        // The rows themselves, not their count: every document once,
        // whichever lane answers a statement written plainly.
        for g in [&subject, &oracle] {
            let rows = run(g, "MATCH (h:Entity {k: 1000})<-[:DRIFTS_TO]-(d) RETURN d.k ORDER BY d.k");
            assert_eq!(rows, (0..MENTIONS).map(|k| vec![Value::Int(k)]).collect::<Vec<_>>(), "tables {tables}");
        }
        let listed = "MATCH (h:Entity {k: 1000}) CALL { WITH h MATCH (h)<-[r:DRIFTS_TO]-(d) RETURN collect(d.k) AS ks } UNWIND ks AS k RETURN k ORDER BY k";
        let (rows, c) = counted(&subject, listed, BTreeMap::new());
        assert_eq!(rows, (0..MENTIONS).map(|k| vec![Value::Int(k)]).collect::<Vec<_>>(), "tables {tables}");
        assert_eq!(count(&c, WINDOWED), 1, "tables {tables}: {c:#?}");
    }
}

/// A LIMIT STOPS THE HOP AT ITS FIRST WINDOW: five rows of the hub's
/// mentions bind a window's relationships, not its ten thousand.
#[test]
fn a_limit_stops_the_hop_at_its_first_window() {
    let limited = under_the_hub(
        "MATCH (h)<-[r:DRIFTS_TO]-(d) WITH r, d LIMIT 5 RETURN count(r) AS n, collect(type(r)) AS types, count(DISTINCT d) AS ds",
        "n, types, ds",
    );
    let five = Value::List(vec![Value::Str("DRIFTS_TO".into()); 5].into());
    for tables in [true, false] {
        let (subject, oracle) = (estate(tables, true), estate(tables, false));
        let (rows, c) = counted(&subject, &limited, BTreeMap::new());
        assert_eq!(rows, [vec![Value::Int(5), five.clone(), Value::Int(5)]], "tables {tables}");
        assert_eq!(count(&c, WINDOWED), 1, "tables {tables}: {c:#?}");
        assert!(count(&c, LEAN) <= WINDOW, "tables {tables}: {} relationships bound for five rows: {c:#?}", count(&c, LEAN));
        let (orows, oc) = counted(&oracle, &limited, BTreeMap::new());
        assert_eq!(rows, orows, "tables {tables}");
        assert_eq!(count(&oc, LEAN), MENTIONS as u64, "the premise: tables {tables}: every mention is bound: {oc:#?}");
    }
}

/// AN UNDIRECTED HOP OVER A LARGE ADJACENCY gives each relationship as it
/// did: one that leaves, one that arrives, and a self-loop once. A node with
/// 5,000 leaving, 5,000 arriving and three loops, its relationship bound (the
/// two sides visited one after the other) and not bound (one visit of both).
#[test]
fn an_undirected_hop_over_a_large_adjacency_gives_each_relationship_as_it_did() {
    let under_big = |body: &str, returns: &str| format!("MATCH (x:Big) CALL {{ WITH x {body} }} RETURN {returns}");
    let bound = under_big(
        "MATCH (x)-[r:R]-(y) RETURN count(r) AS n, count(DISTINCT y) AS ys, sum(CASE WHEN y:Big THEN 1 ELSE 0 END) AS loops, \
         collect(type(r))[0] AS t",
        "n, ys, loops, t",
    );
    let unbound = under_big(
        "MATCH (x)-[:R]-(y) RETURN count(y) AS n, count(DISTINCT y) AS ys, sum(CASE WHEN y:Big THEN 1 ELSE 0 END) AS loops",
        "n, ys, loops",
    );
    let row_by_row = "MATCH (x:Big) CALL { WITH x MATCH (x)-[r:R]-(y) RETURN collect(y.k) AS ks } UNWIND ks AS k RETURN k ORDER BY k"
        .to_string();
    for tables in [true, false] {
        let build = |windowed: bool| {
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            g.set_degree_table_after(if tables { 0 } else { u64::MAX });
            g.set_windowed_expansion(windowed);
            run(&g, "CREATE (:Big {k: -1})");
            run(&g, "MATCH (x:Big) UNWIND range(0, 4999) AS i CREATE (x)-[:R]->(:Small {k: i})");
            run(&g, "MATCH (x:Big) UNWIND range(5000, 9999) AS i CREATE (:Small {k: i})-[:R]->(x)");
            run(&g, "MATCH (x:Big) UNWIND range(1, 3) AS i CREATE (x)-[:R {loop: i}]->(x)");
            g
        };
        let (subject, oracle) = (build(true), build(false));
        for (what, src) in [("its relationship bound", &bound), ("no relationship bound", &unbound), ("row by row", &row_by_row)] {
            let (rows, c) = counted(&subject, src, BTreeMap::new());
            assert_eq!(count(&c, WINDOWED), 1, "tables {tables}: {what}: {c:#?}");
            let (orows, oc) = counted(&oracle, src, BTreeMap::new());
            assert_eq!(rows, orows, "tables {tables}: {what}");
            assert_eq!(count(&oc, WINDOWED), 0, "tables {tables}: {what}: {oc:#?}");
        }
        // Written out, so that two arms cannot be wrong alike: ten thousand
        // and the three loops, each once.
        assert_eq!(
            run(&subject, &bound),
            [vec![Value::Int(10_003), Value::Int(10_001), Value::Int(3), Value::Str("R".into())]],
            "tables {tables}"
        );
        assert_eq!(run(&subject, &unbound), [vec![Value::Int(10_003), Value::Int(10_001), Value::Int(3)]], "tables {tables}");
        let mut ks: Vec<Vec<Value>> = (0..10_000).map(|k| vec![Value::Int(k)]).collect();
        ks.splice(0..0, vec![vec![Value::Int(-1)]; 3]);
        assert_eq!(run(&subject, &row_by_row), ks, "tables {tables}");
    }
}

/// A TRANSACTION'S OWN ROWS ARE AMONG THEM. A transaction that has made a
/// mention of the hub and deleted another reads the hub's adjacency from the
/// store with its own rows laid over it: the one it made is there, the one
/// it deleted is not, and the row is still expanded a window at a time.
#[test]
fn a_transaction_that_has_written_the_hub_expands_its_own_rows() {
    let seen = |g: &Graph| {
        g.begin_txn().expect("begin");
        run(g, "MATCH (h:Entity {k: 1000}) CREATE (:Doc {k: 50000})-[:DRIFTS_TO]->(h)");
        run(g, "MATCH (:Doc {k: 7})-[x:DRIFTS_TO]->(:Entity {k: 1000}) DELETE x");
        let (rows, c) = counted(
            g,
            "MATCH (h:Entity {k: 1000})<-[r:DRIFTS_TO]-(d) RETURN count(r), count(DISTINCT d), max(d.k), sum(CASE WHEN \
             d.k = 7 THEN 1 ELSE 0 END)",
            BTreeMap::new(),
        );
        g.commit_txn().expect("commit");
        (rows, c)
    };
    for tables in [true, false] {
        let (rows, c) = seen(&estate(tables, true));
        assert_eq!(rows, [vec![Value::Int(MENTIONS), Value::Int(MENTIONS), Value::Int(50_000), Value::Int(0)]], "tables {tables}");
        assert_eq!(count(&c, WINDOWED), 1, "tables {tables}: {c:#?}");
        assert_eq!(seen(&estate(tables, false)).0, rows, "tables {tables}");
    }
}

/// A ROW NO TABLE SERVES IS READ BY THE TYPES THE HOP LISTS. Under its node
/// an adjacency row's key is type-major; the read took the node's whole row
/// and kept the entries of the listed types, so a hub's rows of every other
/// type were read at each of its visits to be dropped. The hub's ten
/// thousand mentions are read; its two thousand citations are not.
#[test]
fn a_row_read_from_the_store_is_read_by_the_types_the_hop_lists() {
    const BODIES: &str = "store.bodies gathered whole from a span";
    let g = estate(false, true);
    let mentions = under_the_hub("MATCH (h)<-[r:DRIFTS_TO]-(d) RETURN count(r) AS n", "n");
    let (rows, c) = counted(&g, &mentions, BTreeMap::new());
    assert_eq!(rows, [vec![Value::Int(MENTIONS)]]);
    assert!(
        count(&c, BODIES) <= MENTIONS as u64 + 16,
        "{} adjacency rows read for {MENTIONS} mentions: the citations were read: {c:#?}",
        count(&c, BODIES)
    );
    // Of any type, every row is the hop's.
    let any = under_the_hub("MATCH (h)<-[r]-(d) RETURN count(r) AS n", "n");
    let (rows, c) = counted(&g, &any, BTreeMap::new());
    assert_eq!(rows, [vec![Value::Int(MENTIONS + CITES)]]);
    assert!(count(&c, BODIES) >= (MENTIONS + CITES) as u64, "{c:#?}");
}
