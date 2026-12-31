//! Distinct rows and joined rows told apart by one node or two are found by sorting
//! where there are many: the statement answers the same rows in the same order as
//! with the switch off, and as the general plan does.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SORTED: &str = "interp.distinct rows found by sorting";
const BITS: &str = "interp.distinct rows found by one bit an id";
const JOINED: &str = "interp.join rows matched by sorting";

/// A fixed run of numbers.
struct Run(u64);

impl Run {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
}

/// The names of one world.
#[derive(Clone, Copy)]
struct Names {
    reader: &'static str,
    club: &'static str,
    book: &'static str,
    joined: &'static str,
    wrote: &'static str,
    shelf: &'static str,
}

const NAMES: [Names; 2] = [
    Names { reader: "Reader", club: "Club", book: "Book", joined: "JOINED", wrote: "WROTE", shelf: "HOLDS" },
    Names { reader: "Pump", club: "Site", book: "Reading", joined: "STANDS_AT", wrote: "GAVE", shelf: "KEEPS" },
];

/// Readers of clubs, some twice in one, and books each by a reader and in a club.
fn world(n: Names, [readers, clubs, joins, books]: [usize; 4], seed: u64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut run = Run(seed);
    let none = BTreeMap::new();
    let node = |label: &str, i: usize| {
        g.create_node(&[label.to_string()], &BTreeMap::from([("id".to_string(), Value::Int(i as i64))]))
            .expect("a node")
    };
    let of_readers: Vec<u64> = (0..readers).map(|i| node(n.reader, i)).collect();
    let of_clubs: Vec<u64> = (0..clubs).map(|i| node(n.club, i)).collect();
    for _ in 0..joins {
        g.create_rel(of_readers[run.below(readers)], n.joined, of_clubs[run.below(clubs)], &none).expect("joined");
    }
    for i in 0..books {
        let book = node(n.book, i);
        g.create_rel(of_readers[run.below(readers)], n.wrote, book, &none).expect("wrote");
        g.create_rel(of_clubs[run.below(clubs)], n.shelf, book, &none).expect("holds");
    }
    g
}

fn asked(g: &Graph, q: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    let (rows, trace) = engram_observe::with_trace(|| run_query(g, &stmt, BTreeMap::new()));
    let counters = trace.counters().iter().map(|(k, v)| ((*k).to_string(), *v)).collect();
    (rows.unwrap_or_else(|e| panic!("{q}: {e:?}")).rows, counters)
}

/// The counters of `q`, whose rows are held to the switch off's and the general
/// plan's, in their order.
fn held_to_the_tree(g: &Graph, q: &str) -> BTreeMap<String, u64> {
    g.set_columnar_scans(true);
    let (sorted, counters) = asked(g, q);
    g.set_sorted_keys(false);
    let (tree, off) = asked(g, q);
    g.set_sorted_keys(true);
    assert!([SORTED, BITS, JOINED].iter().all(|c| !off.contains_key(*c)), "sorted with the switch off: {q}");
    assert!(sorted == tree, "the rows sorted and the tree's are apart ({} and {}): {q}", sorted.len(), tree.len());
    g.set_columnar_scans(false);
    let (general, _) = asked(g, q);
    g.set_columnar_scans(true);
    assert!(sorted == general, "the rows sorted and the general plan's are apart: {q}");
    counters
}

/// The statements: distinct pairs, distinct nodes, and a join on two nodes and on one.
fn statements(n: Names) -> [String; 4] {
    let Names { reader, club, joined, wrote, shelf, .. } = n;
    [
        format!(
            "MATCH (r:{reader})-[:{joined}]->(c:{club}) WITH DISTINCT r, c MATCH (c)-[:{shelf}]->(b) \
             WHERE b.id < 40 RETURN r.id AS r, c.id AS c, b.id AS b"
        ),
        format!(
            "MATCH (r:{reader})-[:{joined}]->(c:{club}) WITH DISTINCT c MATCH (c)-[:{shelf}]->(b) RETURN c.id AS c, b.id AS b"
        ),
        format!(
            "MATCH (r:{reader})-[:{joined}]->(c:{club}) MATCH (c)-[:{shelf}]->(b)<-[:{wrote}]-(r) \
             RETURN c.id AS id, count(b) AS n ORDER BY n DESC, id ASC"
        ),
        format!(
            "MATCH (r:{reader})-[:{joined}]->(c:{club}) MATCH (c)-[:{shelf}]->(b) \
             RETURN c.id AS id, count(b) AS n ORDER BY id"
        ),
    ]
}

#[test]
fn many_rows_are_sorted_and_answer_as_the_tree_and_the_general_plan_do() {
    for (names, seed) in NAMES.into_iter().zip([1, 2]) {
        let g = world(names, [70, 70, 4_000, 3_000], seed);
        let [pairs, nodes, on_two, on_one] = statements(names);
        let ran = held_to_the_tree(&g, &pairs);
        assert!(ran.contains_key(SORTED), "4,000 rows of pairs were not sorted: {ran:?}");
        let ran = held_to_the_tree(&g, &nodes);
        assert!(ran.contains_key(BITS), "4,000 rows of 70 nodes were not told apart by a bit each: {ran:?}");
        for q in [on_two, on_one] {
            let ran = held_to_the_tree(&g, &q);
            assert!(ran.contains_key("interp.pipeline join runs"), "the premise, a join: {ran:?}");
            assert!(ran.contains_key(JOINED), "a join of 4,000 rows and 3,000 was not sorted: {ran:?}");
        }
    }
}

/// Few rows, and rows told apart by three nodes: the tree, as before.
#[test]
fn few_rows_and_wider_keys_are_left_to_the_tree() {
    let few = world(NAMES[0], [20, 20, 300, 200], 3);
    for q in statements(NAMES[0]) {
        let ran = held_to_the_tree(&few, &q);
        assert!([SORTED, BITS, JOINED].iter().all(|c| !ran.contains_key(*c)), "300 rows were sorted: {q}");
    }
    let many = world(NAMES[0], [40, 40, 1_500, 1_500], 4);
    let ran = held_to_the_tree(
        &many,
        "MATCH (r:Reader)-[:JOINED]->(c:Club)-[:HOLDS]->(b:Book) WHERE b.id < 60 WITH DISTINCT r, c, b \
         MATCH (b)<-[:WROTE]-(w) RETURN r.id AS r, c.id AS c, b.id AS b, w.id AS w",
    );
    assert!([SORTED, BITS].iter().all(|c| !ran.contains_key(*c)), "a key of three was sorted: {ran:?}");
}

/// Worlds of many shapes, each statement over each.
#[test]
fn random_worlds_answer_alike_sorted_and_by_the_tree() {
    let mut run = Run(17);
    let mut sorted = 0;
    for seed in 0..12 {
        let size = [1 + run.below(90), 1 + run.below(90), 900 + run.below(2_000), 200 + run.below(1_500)];
        let g = world(NAMES[0], size, 100 + seed);
        for q in statements(NAMES[0]) {
            // A join on one node of few nodes makes too many rows for a test.
            if size[1] < 20 && !q.contains("ORDER BY n") {
                continue;
            }
            sorted +=
                usize::from(held_to_the_tree(&g, &q).keys().any(|k| [SORTED, BITS, JOINED].contains(&k.as_str())));
        }
    }
    assert!(sorted > 10, "the premise: {sorted} statements were sorted");
}
