//! A vector index over a small label is built from the label's members, each
//! record read once, not from scans of every node (ledger L-2224).
//!
//! A build read the embedding property's column, and then each filter
//! property's, over every node of the partition, and kept the rows of its
//! labels. An adoption from a sidecar holds its base to the same rows, read
//! the same way. On a loaded server (9.5M nodes, labels of a few hundred thousand)
//! that was about a minute for each of 20 vector indexes at every start:
//! 18.5 of the 58 minutes of build 1042's, with the follower's writes
//! dropped the while.
//!
//! Where an index's labels hold at most a quarter of the partition's nodes,
//! the build reads each member's record once, for its embedding and its
//! filter values together. Every search here is held to the answer of a twin
//! graph whose label is the whole partition, which scans as before.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const GATHERED: &str = "graph.a vector index read its labels' members, not its partition";
const SCANS: &str = "store.column scans";
const GETS: &str = "store.gets";

const DIM: usize = 8;
const MOVIES: i64 = 300;

fn run_p(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run_p(g, src, BTreeMap::new())
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn seeded_vec(seed: u64) -> Value {
    Value::List(
        (0..DIM)
            .map(|i| {
                let r = splitmix(seed.wrapping_mul(31).wrapping_add(i as u64));
                Value::Float(((r >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0)
            })
            .collect::<Vec<_>>()
            .into(),
    )
}

fn movie(g: &Graph, i: i64) {
    let mut p = BTreeMap::new();
    p.insert("i".to_string(), Value::Int(i));
    p.insert("embedding".to_string(), seeded_vec(i as u64));
    p.insert("rating".to_string(), Value::Int(i % 10));
    p.insert("genre".to_string(), Value::Str(["drama", "comedy", "noir"][(i % 3) as usize].into()));
    g.create_node(&["Movie".to_string()], &p).expect("node");
}

/// 300 movies with an embedding and two filter properties, their index
/// declared, among `others` nodes of another label that carry neither.
fn corpus(others: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE VECTOR INDEX mi FOR (m:Movie) ON m.embedding WITH [m.rating, m.genre]");
    if others > 0 {
        run(&g, &format!("UNWIND range(1, {others}) AS i CREATE (:Other {{pad: 'p' + toString(i), rating: i % 10}})"));
    }
    for i in 0..MOVIES {
        movie(&g, i);
    }
    g
}

fn q(seed: u64) -> BTreeMap<String, Value> {
    BTreeMap::from([("q".to_string(), seeded_vec(seed))])
}

const PLAIN: &str = "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q LIMIT 10) SCORE AS s RETURN m.i AS i, s";
const FILTERED: &str =
    "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q WHERE m.rating > 6 LIMIT 10) SCORE AS s RETURN m.i AS i, s";
const BY_GENRE: &str =
    "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q WHERE m.genre = 'noir' LIMIT 10) SCORE AS s RETURN m.i AS i, s";

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A LABEL THAT IS A SMALL PART OF ITS PARTITION IS READ BY ITS MEMBERS: 300
/// movies among 20,000 other nodes are built from 300 records and no column
/// scan, and answer as the twin whose label is its whole partition does.
#[test]
fn a_small_labels_vector_index_is_built_from_its_members_records() {
    let g = corpus(20_000);
    let twin = corpus(0);
    let (rows, trace) = engram_observe::with_trace(|| run_p(&g, PLAIN, q(7)));
    let c = trace.counters();
    assert_eq!(count(c, GATHERED), 1, "the build did not read its label's members: {c:#?}");
    assert_eq!(count(c, SCANS), 0, "the build scanned a column over the partition: {c:#?}");
    // The members' records, and the rows the search rescores and returns:
    // not the partition's 20,300.
    assert!(count(c, GETS) <= 2 * MOVIES as u64, "{} store gets for {MOVIES} members: {c:#?}", count(c, GETS));

    let (want, trace) = engram_observe::with_trace(|| run_p(&twin, PLAIN, q(7)));
    let c = trace.counters();
    assert_eq!(count(c, GATHERED), 0, "the premise: a label that is its whole partition is scanned: {c:#?}");
    assert!(count(c, SCANS) >= 1, "the premise: the twin's build scans its columns: {c:#?}");
    assert_eq!(rows.len(), 10);
    assert_eq!(rows, want, "the index built from its members answers otherwise than the one built by its scans");
    for (src, seed) in [(PLAIN, 11), (FILTERED, 7), (FILTERED, 12), (BY_GENRE, 7), (BY_GENRE, 13)] {
        assert_eq!(run_p(&g, src, q(seed)), run_p(&twin, src, q(seed)), "`{src}` at seed {seed}");
    }
}

/// THE INDEX BUILT FROM ITS MEMBERS FOLLOWS ITS GRAPH'S WRITES AS THE OTHER
/// DOES: a movie added, one re-embedded, one deleted, a filter value moved,
/// and a row whose embedding is of another length or no list, which neither
/// indexes.
#[test]
fn the_index_built_from_its_members_follows_writes_as_the_scanned_one_does() {
    let g = corpus(20_000);
    let twin = corpus(0);
    for graph in [&g, &twin] {
        // Rows no index holds, there before the build.
        run(graph, "CREATE (:Movie {i: 9001, embedding: [1.0, 2.0], rating: 9, genre: 'noir'})");
        run(graph, "CREATE (:Movie {i: 9002, embedding: 'none', rating: 9, genre: 'noir'})");
        run(graph, "CREATE (:Movie {i: 9003, rating: 9, genre: 'noir'})");
    }
    assert_eq!(run_p(&g, FILTERED, q(3)), run_p(&twin, FILTERED, q(3)), "before the writes");
    for graph in [&g, &twin] {
        movie(graph, 5_000);
        run_p(graph, "MATCH (m:Movie {i: 4}) SET m.embedding = $q", q(99));
        run(graph, "MATCH (m:Movie {i: 8}) DETACH DELETE m");
        run(graph, "MATCH (m:Movie {i: 12}) SET m.rating = 9");
        run(graph, "MATCH (m:Movie {i: 9003}) SET m.embedding = [0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]");
    }
    for (src, seed) in [(PLAIN, 99), (PLAIN, 5_000), (FILTERED, 3), (BY_GENRE, 99), (FILTERED, 12)] {
        let rows = run_p(&g, src, q(seed));
        assert_eq!(rows, run_p(&twin, src, q(seed)), "`{src}` at seed {seed}, after the writes");
        assert!(!rows.is_empty(), "`{src}` at seed {seed} answered nothing");
    }
}

/// A LABEL THAT IS MORE THAN A QUARTER OF ITS PARTITION IS SCANNED, AS IT
/// WAS: a gather of most of the partition would read as many records, a key
/// at a time.
#[test]
fn a_label_that_is_most_of_its_partition_is_still_scanned() {
    let g = corpus(600);
    let (rows, trace) = engram_observe::with_trace(|| run_p(&g, PLAIN, q(7)));
    let c = trace.counters();
    assert_eq!(count(c, GATHERED), 0, "300 of 900 nodes were read by their members: {c:#?}");
    assert!(count(c, SCANS) >= 1, "{c:#?}");
    assert_eq!(rows, run_p(&corpus(0), PLAIN, q(7)));
}
