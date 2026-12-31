//! A HOP FROM A FEW NODES, or to a few, reads their relationships and nothing of the others: no
//! population of all of them, no column, no table, however much was asked of other nodes before. With
//! no type, with a property of the relationship read, and for a count alone. A hop from many nodes, and
//! from one with many relationships, is scanned as ever.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Dir, Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;
type Counts = BTreeMap<String, u64>;

const FEW: &str = "interp.a hop's aggregate was matched from a few nodes and not scanned";
const POPULATIONS: &str = "graph.relationship populations built";
const TABLES: &str = "graph.adjacency tables built";
const COUNTED: &str = "graph.relationships counted to see whether a few nodes have few";
const TOWNS: u64 = 3_000;
const DEPOTS: u64 = 1_500;
const OF_THE_HUB: u64 = 6_000;

fn run(g: &Graph, src: &str) -> Rows {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn counted(g: &Graph, src: &str) -> (Rows, Counts) {
    engram_observe::with_counters(|| run(g, src))
}

fn of(c: &Counts, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Depots with a dozen relationships each going out and two coming in, a hub among them, and towns with
/// roads between them: some ninety thousand relationships of forty types. Three depots are `Rare`.
fn country() -> (Graph, Vec<u64>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for ddl in ["CREATE INDEX FOR (d:Depot) ON (d.k)", "CREATE INDEX FOR (d:Depot) ON (d.kind)"] {
        run_stmt(&g, &parse_any(ddl).expect("parse"), BTreeMap::new()).expect("declared");
    }
    let node = |labels: &[&str], props: &[(&str, Value)]| {
        let labels: Vec<String> = labels.iter().map(|l| l.to_string()).collect();
        g.create_node(&labels, &props.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()).expect("a node")
    };
    let towns: Vec<u64> = (0..TOWNS).map(|_| node(&["Town"], &[])).collect();
    let town = |i: u64| towns[(i % TOWNS) as usize];
    let road = |from: u64, i: u64, to: u64| {
        let by = BTreeMap::from([("maker".to_string(), Value::Int((i % 5) as i64))]);
        g.create_rel(from, &format!("R{}", i % 40), to, &by).expect("a road");
    };
    for i in 0..TOWNS * 22 {
        road(town(i), i, town(i * 7 + 131));
    }
    for k in 0..DEPOTS {
        let labels: &[&str] = if (7..10).contains(&k) { &["Depot", "Rare"] } else { &["Depot"] };
        let kind = Value::Str(if k < 100 { "a" } else { "b" }.into());
        let depot = node(labels, &[("k", Value::Int(k as i64)), ("kind", kind)]);
        let going_out = if k == 0 { OF_THE_HUB } else { 12 };
        for j in 0..going_out {
            road(depot, k + j, town(k * 12 + j));
        }
        for j in 0..2 {
            road(town(k + j), k + j, depot);
        }
    }
    (g, towns)
}

const ASKED_OF_A_FEW: [&str; 7] = [
    "MATCH (n:Depot {kind: 'a'})-[r]->(m) WHERE n.k IN [7, 8, 9] RETURN count(r.maker) AS n, sum(r.maker) AS s",
    "MATCH (n:Depot) WHERE n.k IN [7, 8, 9] MATCH (n)-[r]->(m) RETURN r.maker AS maker, count(*) AS n ORDER BY maker",
    "MATCH (n:Depot) WHERE n.k IN [7, 8, 9] AND n.kind = 'a' MATCH (n)-[r]->(m:Town) WHERE r.maker > 2 RETURN count(*) AS n",
    "MATCH (n:Depot {k: 8})-[r]->(m) RETURN count(r) AS n",
    "MATCH (n:Depot {k: 8})<-[r]-(m) RETURN count(r) AS n, max(r.maker) AS most",
    "MATCH (m)-[r]->(n:Depot {k: 8}) RETURN count(r.maker) AS n, sum(r.maker) AS s",
    "MATCH (n:Rare)-[r]->(m) RETURN count(r.maker) AS n, min(r.maker) AS least",
];

#[test]
fn a_few_nodes_relationships_are_read_and_nothing_is_built() {
    let (g, towns) = country();
    g.set_columnar_scans(false);
    let is: Vec<Rows> = ASKED_OF_A_FEW.iter().map(|src| run(&g, src)).collect();
    g.set_columnar_scans(true);
    assert_eq!(is[0][0][0], Value::Int(36), "the premise: a dozen of each of three");
    // Which were not taken for a few's, told once each was asked what it built.
    let mut others: Vec<String> = Vec::new();
    let mut ask = |when: &str| {
        for (src, is) in ASKED_OF_A_FEW.iter().zip(&is) {
            let (rows, c) = counted(&g, src);
            assert_eq!(&rows, is, "{when}: `{src}`");
            assert_eq!(of(&c, POPULATIONS), 0, "{when}: every relationship was gathered for a few nodes: `{src}`");
            assert_eq!(of(&c, TABLES), 0, "{when}: a table of every relationship was built for a few nodes: `{src}`");
            if of(&c, FEW) != 1 {
                others.push(format!("{when}: `{src}`"));
            }
        }
    };
    ask("asked first");
    let r1 = Some(vec![g.type_token_peek("R1").expect("a type made")]);
    for &t in towns.iter().take(1_100) {
        g.count_adjacent_memo(t, Dir::Out, &r1);
    }
    ask("asked after 1,100 others");
    assert!(others.is_empty(), "matched as any number of nodes is, and not from a few: {others:?}");
}

/// MANY NODES, or one that has many relationships, are scanned for, and what was counted before is no
/// more than a thirty-second of all.
#[test]
fn many_nodes_relationships_are_scanned_as_ever() {
    let (g, _) = country();
    let all = g.count_all_rels();
    // Asked first, with no table that says how many they are: its keys are walked, and no more of them.
    let (_, c) = counted(&g, "MATCH (n:Depot {k: 0})-[r]->(m) RETURN count(r.maker) AS n, sum(r.maker) AS s");
    let walked = of(&c, COUNTED);
    assert!(walked > 0, "the premise: the hub's keys were walked");
    assert!(walked <= all / 32 + 1, "counted to the last: {walked} of {all}");
    for src in [
        "MATCH (n:Depot)-[r]->(m) RETURN count(r.maker) AS n, sum(r.maker) AS s",
        "MATCH (n:Depot {k: 0})-[r]->(m) RETURN count(r.maker) AS n, sum(r.maker) AS s",
        "MATCH (n:Town)-[r]->(m:Town) RETURN r.maker AS maker, count(*) AS n ORDER BY maker",
    ] {
        g.set_columnar_scans(false);
        let is = run(&g, src);
        g.set_columnar_scans(true);
        let (rows, c) = counted(&g, src);
        assert_eq!(rows, is, "`{src}`");
        assert_eq!((of(&c, FEW), of(&c, "interp.columnar hop aggregate scans")), (0, 1), "not scanned: `{src}`");
        assert!(of(&c, COUNTED) <= all / 32 + DEPOTS + 1, "counted to the last: {} of {all}: `{src}`", of(&c, COUNTED));
    }
}
