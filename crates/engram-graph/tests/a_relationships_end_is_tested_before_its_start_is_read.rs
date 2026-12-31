//! A walk of a type's relationships, for a hop whose end the pattern tests and whose start it doesn't, reads
//! the end first: a start is read only where the row is made. For a statement that reads and for one that
//! writes; the rows and their order are those of the relationships as they were made.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;
type Counts = BTreeMap<String, u64>;

const IN_FULL: &str = "graph.nodes materialised in full";
const PROJECTED: &str = "graph.projected node materialisations";
const PASSED: &str = "interp.a relationship's start was not read: its end is not the pattern's";

const DOORS: usize = 40;
const HALLS: usize = 3;

fn counted(g: &Graph, src: &str) -> (Rows, Counts) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows, c)
}

fn of(c: &Counts, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn nodes_read(c: &Counts) -> u64 {
    of(c, IN_FULL) + of(c, PROJECTED)
}

/// Forty doors, `n` 0 to 39, and three halls, 40 to 42. Three hundred relationships as they are made: most
/// from door to door, every thirtieth to a hall, and among those that follow some from a hall, between
/// halls, from a hall to itself, and two between the same two.
fn country() -> (Graph, Vec<(usize, usize)>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let nodes: Vec<u64> = (0..DOORS + HALLS)
        .map(|n| {
            let label = if n < DOORS { "Door" } else { "Hall" };
            g.create_node(&[label.to_string()], &BTreeMap::from([("n".to_string(), Value::Int(n as i64))])).expect("a node")
        })
        .collect();
    let mut made: Vec<(usize, usize)> = (0..300)
        .map(|i| {
            let to = if i % 30 == 7 { DOORS + i % HALLS } else { (i * 7 + 3) % DOORS };
            (((i * 11) % DOORS), to)
        })
        .collect();
    made.extend([(41, 5), (40, 42), (41, 41), (9, 40), (9, 40)]);
    for (from, to) in &made {
        g.create_rel(nodes[*from], "LEADS_TO", nodes[*to], &BTreeMap::new()).expect("a relationship");
    }
    (g, made)
}

fn is_a_hall(n: usize) -> bool {
    n >= DOORS
}

fn pairs(of: impl Iterator<Item = (usize, usize)>) -> Rows {
    of.map(|(a, b)| vec![Value::Int(a as i64), Value::Int(b as i64)]).collect()
}

#[test]
fn a_start_is_read_only_of_a_relationship_that_ends_where_the_pattern_says() {
    let (g, made) = country();
    let all = made.len() as u64;
    let to_a_hall = made.iter().filter(|(_, to)| is_a_hall(*to)).count() as u64;
    for (what, src, into) in [
        ("read", "MATCH (e)-[:LEADS_TO]->(c:Hall) RETURN e.n AS e, c.n AS c", to_a_hall),
        ("read by its value", "MATCH (e)-[:LEADS_TO]->(c:Hall {n: 41}) WITH e, c RETURN e.n AS e, c.n AS c", to_a_hall),
        ("written", "MATCH (e)-[:LEADS_TO]->(c:Hall) SET e.seen = true RETURN count(*) AS n", to_a_hall),
    ] {
        let (_, c) = counted(&g, src);
        // Each one's end, and for a row its start and what a write reads again.
        let most = all + 6 * into;
        assert!(most < 2 * all, "the premise");
        assert!(nodes_read(&c) <= most, "a start was read of a relationship that leads elsewhere: {what}: {} of {most}: {c:?}", nodes_read(&c));
    }
    let (_, c) = counted(&g, "MATCH (e)-[:LEADS_TO]->(c:Hall) RETURN e.n AS e, c.n AS c");
    assert_eq!((of(&c, PASSED), nodes_read(&c)), (all - to_a_hall, all + to_a_hall), "{c:?}");
}

#[test]
fn the_rows_are_the_relationships_in_their_order() {
    let (g, made) = country();
    let both = |(a, b): (usize, usize)| if a == b { vec![(a, b)] } else { vec![(a, b), (b, a)] };
    let to = |src: &str| counted(&g, src).0;
    assert_eq!(
        to("MATCH (e)-[:LEADS_TO]->(c:Hall) RETURN e.n AS e, c.n AS c"),
        pairs(made.iter().copied().filter(|(_, b)| is_a_hall(*b)))
    );
    assert_eq!(
        to("MATCH (e)<-[:LEADS_TO]-(c:Hall) RETURN e.n AS e, c.n AS c"),
        pairs(made.iter().map(|(a, b)| (*b, *a)).filter(|(_, b)| is_a_hall(*b)))
    );
    assert_eq!(
        to("MATCH (e)-[:LEADS_TO]-(c:Hall) RETURN e.n AS e, c.n AS c"),
        pairs(made.iter().copied().flat_map(both).filter(|(_, b)| is_a_hall(*b)))
    );
    // A statement that writes, its rows as it returns them.
    assert_eq!(
        to("MATCH (e)-[r:LEADS_TO]->(c:Hall) SET r.seen = true RETURN e.n AS e, c.n AS c"),
        pairs(made.iter().copied().filter(|(_, b)| is_a_hall(*b)))
    );
    // Nothing of the end is asked: the start is read as ever.
    assert_eq!(to("MATCH (e)-[:LEADS_TO]->(c) RETURN e.n AS e, c.n AS c"), pairs(made.iter().copied()));
}
