//! A hop from a start its pattern leaves alone, to a few ends, begins at the ends: to a small label, or to
//! the nodes a key of the WHERE names. Their own relationships are read and no others of the graph's; the
//! rows are those of the walk of every relationship and in its order, whichever that is at the time; and
//! ends that turn out to have many relationships are walked to as ever.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::explain::describe;
use engram_graph::{AccessScope, Graph, Visibility, run_query, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;
type Counts = BTreeMap<String, u64>;

const BEGUN: &str = "interp.seed begun at a hop's few far ends";
const READ: &str = "interp.relationships read of a hop's few far ends";
const SCANNED: &str = "graph.rel-driven seed scanned the whole partition";
const RECORDS: &str = "graph.rels materialised in full";
const TABLES: &str = "graph.adjacency tables built";

const SPARE: u64 = 1_500;
const BESIDE: u64 = 40_000;
const TO_THE_HUB: u64 = 30_000;

/// The names a graph and its statements are written with, and others for the same.
const NAMES: [&str; 10] = ["Spare", "Hall", "Depot", "Stall", "Porter", "Guest", "BESIDE", "LEADS_TO", "OPENS_ON", "Nobody"];
const OTHERS: [&str; 10] = ["Uno", "Dos", "Tres", "Cuatro", "Cinco", "Seis", "SIETE", "OCHO", "NUEVE", "Diez"];

fn named(src: &str, names: &[&str; 10]) -> String {
    NAMES.iter().zip(names).fold(src.to_string(), |s, (was, is)| s.replace(was, is))
}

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

/// Seventy thousand relationships that lead elsewhere, thirty of them to one depot; and ten halls, two other
/// depots, two thousand stalls and three hundred callers, with a few hundred between them at random: halls
/// among themselves, to themselves, and two of one kind between the same two.
fn country(names: &[&str; 10], seed: u64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let index = named("CREATE INDEX FOR (s:Stall) ON (s.k)", names);
    run_stmt(&g, &parse_any(&index).expect("parse"), BTreeMap::new()).expect("declared");
    let node = |labels: &[&str], props: &[(&str, u64)]| {
        let labels: Vec<String> = labels.iter().map(|l| named(l, names)).collect();
        let props = props.iter().map(|(k, v)| (k.to_string(), Value::Int(*v as i64))).collect();
        g.create_node(&labels, &props).expect("a node")
    };
    let rel = |a: u64, t: &str, b: u64, w: u64| {
        let props = BTreeMap::from([("w".to_string(), Value::Int(w as i64))]);
        g.create_rel(a, &named(t, names), b, &props).expect("a relationship");
    };
    let mut state = seed;
    let mut draw = |n: u64| {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) % n
    };
    let spare: Vec<u64> = (0..SPARE).map(|_| node(&["Spare"], &[("g", 9)])).collect();
    let depots: Vec<u64> = (0..3).map(|k| node(&["Depot"], &[("k", k)])).collect();
    let callers: Vec<u64> = (0..300u64)
        .map(|i| {
            let labels: &[&str] = match i % 4 {
                0 => &["Porter"],
                1 => &["Guest"],
                2 => &["Porter", "Guest"],
                _ => &[],
            };
            node(labels, &[("g", i % 7), ("p", i % 11)])
        })
        .collect();
    // Among the callers' ids, so that the ends' order is not the starts'.
    let halls: Vec<u64> = (0..10).map(|k| node(&["Hall"], &[("k", k), ("g", k)])).collect();
    let stalls: Vec<u64> = (0..2_000).map(|k| node(&["Stall"], &[("k", k)])).collect();
    for i in 0..BESIDE / 2 {
        rel(spare[(i % SPARE) as usize], "BESIDE", spare[((i * 7 + 1) % SPARE) as usize], i);
    }
    for i in 0..TO_THE_HUB {
        rel(spare[(i % SPARE) as usize], "LEADS_TO", depots[0], i);
    }
    for i in 0..500 {
        let t = ["LEADS_TO", "OPENS_ON", "BESIDE"][draw(3) as usize];
        let caller = callers[draw(300) as usize];
        let hall = halls[draw(10) as usize];
        match draw(8) {
            0 => rel(hall, t, hall, i),
            1 => rel(hall, t, halls[draw(10) as usize], i),
            2 => rel(hall, t, caller, i),
            3 => rel(caller, t, depots[1 + draw(2) as usize], i),
            4 => rel(caller, t, stalls[draw(2_000) as usize], i),
            5 => {
                rel(caller, t, hall, i);
                rel(caller, t, hall, i + 1_000);
            }
            _ => rel(caller, t, hall, i),
        }
    }
    rel(callers[0], "LEADS_TO", depots[1], 1);
    rel(callers[1], "LEADS_TO", stalls[77], 1);
    for i in 0..BESIDE / 2 {
        rel(spare[(i % SPARE) as usize], "BESIDE", spare[((i * 11 + 3) % SPARE) as usize], i);
    }
    g
}

/// Begun at the halls, or at the ones the WHERE names.
const TAKEN: [&str; 10] = [
    "MATCH (e)-[r:LEADS_TO|OPENS_ON]->(c:Hall) RETURN e.g AS g, c.k AS k, type(r) AS t",
    "MATCH (e)-[r:LEADS_TO|OPENS_ON]->(c:Hall) RETURN e.g AS g, r.w AS w, c.k AS k",
    "MATCH (e)-[r:LEADS_TO|OPENS_ON]->(c:Hall) WITH c, count(r) AS a, count(DISTINCT e.p) AS b, count(e.p) AS d \
     RETURN sum(a) AS a, sum(b) AS b, sum(d) AS d",
    "MATCH (e)<-[:LEADS_TO]-(c:Hall) RETURN e.g AS g, c.k AS k",
    "MATCH (e)-[:LEADS_TO|OPENS_ON]-(c:Hall) RETURN e.g AS g, c.k AS k",
    "MATCH (e)-[r]->(c:Hall) RETURN e.g AS g, type(r) AS t, c.k AS k",
    "MATCH (e)-[r]-(c:Hall) RETURN e.g AS g, r.w AS w, c.k AS k",
    "MATCH (e)-[:LEADS_TO|OPENS_ON]->(c:Hall) WHERE c.k = 3 RETURN e.g AS g, e.p AS p",
    "MATCH (e)-[:LEADS_TO|OPENS_ON]->(c:Hall) WHERE c.k IN [2, 5] AND (e:Porter OR e:Guest) RETURN e.p AS p, c.k AS k",
    "UNWIND [1, 4, 4] AS k MATCH (e)-[:LEADS_TO|OPENS_ON]->(c:Hall) WHERE c.k = k RETURN k, e.g AS g",
];

/// By whichever road, the same.
const EITHER: [&str; 6] = [
    "MATCH (e)-[:LEADS_TO|OPENS_ON]->(c:Hall) RETURN e.g AS g, c.k AS k LIMIT 3",
    "MATCH (e)-[r:OPENS_ON]->(c:Hall) WHERE r.w > 100 RETURN r.w AS w LIMIT 5",
    "MATCH (c)-[:LEADS_TO|OPENS_ON]->(c:Hall) RETURN c.k AS k",
    "MATCH (e)-[:LEADS_TO {w: 12}]->(c:Hall) RETURN e.g AS g",
    "MATCH (d:Depot {k: 1}) OPTIONAL MATCH (e)-[:LEADS_TO]->(c:Hall) WHERE c.k = d.k RETURN d.k AS k, e.g AS g",
    "MATCH (e)-[:LEADS_TO|OPENS_ON]->(c:Hall) RETURN e.g AS g, count(*) AS n",
];

/// `srcs` with the ends begun at and without, the walk asked before and after: what it may have built by
/// then, it has.
fn compared(g: &Graph, srcs: &[&str], when: &str) {
    for src in srcs {
        g.set_few_far_ends(false);
        run(g, src);
        g.set_few_far_ends(true);
        let is = run(g, src);
        g.set_few_far_ends(false);
        let walked = run(g, src);
        g.set_few_far_ends(true);
        assert_eq!(is, walked, "{when}: other rows, or in another order, than the walk's: `{src}`");
    }
}

#[test]
fn a_few_ends_relationships_are_read_and_no_others() {
    let g = country(&NAMES, 5);
    let mut others: Vec<String> = Vec::new();
    for src in TAKEN {
        let (rows, c) = counted(&g, src);
        assert!(!rows.is_empty(), "the premise: `{src}`");
        if of(&c, BEGUN) == 0 || of(&c, SCANNED) + of(&c, TABLES) > 0 {
            others.push(format!("`{src}`: {c:?}"));
        }
    }
    assert!(others.is_empty(), "every relationship of the graph was read for a few ends: {others:#?}");
    // Nor a record of a relationship nothing is read of.
    let src = "MATCH (e)-[:LEADS_TO|OPENS_ON]->(c:Hall) RETURN e.g AS g, c.k AS k";
    let (rows, c) = counted(&g, src);
    assert_eq!(of(&c, READ), rows.len() as u64, "a relationship read for each row: {c:?}");
    assert_eq!(of(&c, RECORDS), 0, "a relationship's record was read for nothing: {c:?}");
}

/// Two graphs at random: with no table held, with the types' table held, in a session that sees part of the
/// graph, and in a transaction that has written.
#[test]
fn the_rows_and_their_order_are_the_walks() {
    for seed in [5, 91] {
        let g = country(&NAMES, seed);
        compared(&g, &TAKEN, "no table held");
        compared(&g, &EITHER, "no table held");
        let (_, c) = counted(&g, "MATCH (a)-[r:LEADS_TO|OPENS_ON]->(b) RETURN count(r) AS n, sum(a.g) AS s");
        let held = "MATCH (e)-[:LEADS_TO|OPENS_ON]->(c:Hall) RETURN e.g AS g, c.k AS k";
        g.set_few_far_ends(false);
        let (_, walked) = counted(&g, held);
        g.set_few_far_ends(true);
        assert_eq!(of(&walked, SCANNED), 0, "the premise: the types' table is held now: {c:?}, {walked:?}");
        compared(&g, &TAKEN, "the table held");
        compared(&g, &EITHER, "the table held");

        let hides = |label: &str| Visibility { only: None, hidden: BTreeSet::from([label.to_string()]) };
        let part = AccessScope { labels: hides("Guest"), types: hides("OPENS_ON"), denied_props: BTreeSet::new() };
        with_access(Some(Arc::new(part)), || {
            compared(&g, &TAKEN, "a session that sees part");
            compared(&g, &EITHER, "a session that sees part");
        });

        g.begin_txn().expect("begin");
        for src in [
            "MATCH (a:Porter), (c:Hall {k: 3}) WITH a, c LIMIT 5 CREATE (a)-[:OPENS_ON {w: 7}]->(c)",
            "MATCH (c:Hall {k: 5})<-[r:LEADS_TO]-() DELETE r",
        ] {
            run_stmt(&g, &parse_any(src).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e:?}"));
        }
        compared(&g, &TAKEN, "in a transaction that has written");
        compared(&g, &EITHER, "in a transaction that has written");
        g.rollback_txn();
        compared(&g, &TAKEN, "after it");
    }
}

/// THE END A KEY OF THE WHERE NAMES: one of a small label, the others not asked for theirs though one has
/// thirty thousand; and one of a label of any size, by its declared index.
#[test]
fn a_key_in_the_where_names_the_end() {
    let g = country(&NAMES, 5);
    for src in [
        "MATCH (e)-[:LEADS_TO]->(c:Depot) WHERE c.k = 1 RETURN e.p AS p",
        "MATCH (e)-[:LEADS_TO]->(c:Depot) WHERE c.k = 1 AND (e:Porter OR e:Guest) RETURN e.p AS p",
        "MATCH (e)-[:LEADS_TO]->(c:Stall) WHERE c.k = 77 RETURN e.p AS p",
    ] {
        let (rows, c) = counted(&g, src);
        assert!(!rows.is_empty(), "the premise: `{src}`");
        assert_eq!((of(&c, BEGUN), of(&c, SCANNED)), (1, 0), "the end's key was not asked: `{src}`: {c:?}");
        assert!(of(&c, READ) < 100, "the others' relationships were read as well: `{src}`: {c:?}");
        compared(&g, &[src], "a key in the WHERE");
    }
}

#[test]
fn what_is_not_a_few_is_walked_as_ever() {
    let g = country(&NAMES, 5);
    for src in [
        // One of the three has thirty thousand.
        "MATCH (e)-[:LEADS_TO]->(c:Depot) RETURN e.g AS g",
        // Two thousand of them, and no key.
        "MATCH (e)-[:LEADS_TO]->(c:Stall) RETURN e.g AS g",
        "MATCH (e:Porter)-[:LEADS_TO]->(c:Hall) RETURN e.g AS g",
        "MATCH (e)-[:LEADS_TO]->(c) WHERE c.k = 3 RETURN e.g AS g",
        "MATCH p = (e)-[:LEADS_TO]->(c:Hall) RETURN length(p) AS n",
        "MATCH (e)-[:LEADS_TO|OPENS_ON*1..2]->(c:Hall) RETURN count(*) AS n",
    ] {
        let (rows, c) = counted(&g, src);
        assert_eq!(of(&c, BEGUN), 0, "begun at ends that are not a few: `{src}`: {c:?}");
        g.set_few_far_ends(false);
        assert_eq!(rows, run(&g, src), "`{src}`");
        g.set_few_far_ends(true);
    }
    g.set_few_far_ends(false);
    // Of no type, which no type's table answers.
    let (_, c) = counted(&g, TAKEN[5]);
    assert_eq!((of(&c, BEGUN), of(&c, SCANNED)), (0, 1), "switched off it is walked: {c:?}");
    // Nor is there anything to save in a graph of few relationships.
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(0, 99) AS i CREATE (:Porter {g: i})-[:LEADS_TO]->(:Hall {k: i})");
    let (rows, c) = counted(&g, "MATCH (e)-[:LEADS_TO]->(c:Hall) RETURN e.g AS g");
    assert_eq!((rows.len(), of(&c, BEGUN)), (100, 0), "{c:?}");
}

#[test]
fn a_plan_says_which_end_a_hop_may_begin_at() {
    let g = country(&NAMES, 5);
    let plan = |src: &str| {
        let stmt = parse_any(src).expect("parse");
        format!("{:?}", describe(&g, &stmt, &BTreeMap::new()).expect("described"))
    };
    const FROM: &str = "the hop's far end c:Hall";
    assert!(plan(TAKEN[0]).contains(FROM), "{}", plan(TAKEN[0]));
    assert!(plan("MATCH (e)-[:LEADS_TO]->(c:Stall) WHERE c.k = 77 RETURN e.p AS p").contains("the hop's far end c:Stall"));
    let by_none = plan("MATCH (e)-[:LEADS_TO]->(c:Stall) RETURN e.p AS p");
    assert!(!by_none.contains("far end"), "{by_none}");
    // A session is told nothing of a label it may not see.
    let hidden = Visibility { only: None, hidden: BTreeSet::from(["Hall".to_string()]) };
    let part = AccessScope { labels: hidden, types: Visibility::all(), denied_props: BTreeSet::new() };
    let told = with_access(Some(Arc::new(part)), || plan("MATCH (e)-[:LEADS_TO]->(c:Hall) RETURN e.p AS p"));
    assert!(!told.contains("far end"), "{told}");
}

/// NO NAME DECIDES: the same graph and statements under other names, the same rows and the same reads.
#[test]
fn the_same_under_other_names() {
    let (g, h) = (country(&NAMES, 5), country(&OTHERS, 5));
    for src in TAKEN.iter().filter(|s| !s.contains("type(r)")) {
        let (rows, c) = counted(&g, src);
        let (renamed, d) = counted(&h, &named(src, &OTHERS));
        assert_eq!(rows, renamed, "`{src}`");
        assert_eq!((of(&c, BEGUN), of(&c, READ)), (of(&d, BEGUN), of(&d, READ)), "`{src}`");
    }
}
