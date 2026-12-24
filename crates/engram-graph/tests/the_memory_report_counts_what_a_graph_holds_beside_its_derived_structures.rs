//! The memory report counts the vector indexes, the text indexes, the degree
//! tables and the change logs a graph holds (ledger L-2281).
//!
//! It counted the adjacency tables, the memberships, the range and composite
//! indexes and the property columns, and the server's memory line called
//! everything else of the resident set unattributed: 10 to 18 GB of 27 to 39
//! on a loaded server, which warmed twenty vector indexes and thirteen fulltext
//! indexes at its start and built degree tables for its statements. A graph
//! holds each of those for as long as it serves, and each is counted here at
//! no less than its payload.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Dir, Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"));
}

fn rows(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, params).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

fn vector(seed: u64, dim: usize) -> Vec<f64> {
    (0..dim).map(|i| (((seed * 31 + i as u64) % 97) as f64 / 97.0) - 0.5 + 0.01 * (i as f64 + 1.0)).collect()
}

/// A VECTOR INDEX IS COUNTED AT NO LESS THAN ITS VECTORS: four hundred
/// vectors of thirty-two dimensions are 51,200 bytes of `f32`, and their ids
/// beside them.
#[test]
fn a_vector_index_a_graph_holds_is_counted_at_no_less_than_its_vectors() {
    const DIM: usize = 32;
    const VECTORS: usize = 400;
    let g = graph();
    ddl(&g, "CREATE VECTOR INDEX vi FOR (v:V) ON (v.e)");
    for i in 0..VECTORS {
        let mut props = BTreeMap::new();
        props.insert("i".to_string(), Value::Int(i as i64));
        props.insert(
            "e".to_string(),
            Value::List(vector(i as u64, DIM).into_iter().map(Value::Float).collect::<Vec<_>>().into()),
        );
        g.create_node(&["V".to_string()], &props).expect("a node");
    }
    let (hits, _) = g.vector_query("vi", 5, &vector(7, DIM)).expect("a search");
    assert_eq!(hits.len(), 5, "the search answers");
    let r = g.memory_report();
    assert_eq!(r.vector_indexes, 1, "the index the search built is held, and counted: {r:?}");
    assert!(
        r.vector_index_bytes >= VECTORS * DIM * std::mem::size_of::<f32>() + VECTORS * std::mem::size_of::<u64>(),
        "a vector index of {VECTORS} vectors of {DIM} dimensions is counted at {} bytes",
        r.vector_index_bytes
    );
    assert_eq!((r.text_indexes, r.degree_tables), (0, 0), "nothing else is held: {r:?}");
}

/// A FULLTEXT INDEX AND A TRIGRAM INDEX ARE COUNTED AT NO LESS THAN THEIR
/// POSTINGS. Six hundred documents of four distinct terms each are 2,400
/// postings; six hundred paths of some thirty-six characters are some
/// 20,000 trigram pairs. Six hundred, because a label of fewer than 512
/// members is scanned and its trigram index never asked for.
#[test]
fn the_text_indexes_a_graph_holds_are_counted_at_no_less_than_their_postings() {
    const DOCS: usize = 600;
    let g = graph();
    for i in 0..DOCS {
        let mut props = BTreeMap::new();
        props.insert("name".to_string(), Value::Str(format!("doc{i}")));
        props.insert("title".to_string(), Value::Str(format!("alpha{i} beta{i} gamma{i} shared")));
        props.insert("path".to_string(), Value::Str(format!("/srv/files/ordinary{i:04}.document.txt")));
        g.create_node(&["Doc".to_string()], &props).expect("a node");
    }
    ddl(&g, "CREATE FULLTEXT INDEX docs FOR (d:Doc) ON EACH [d.title]");
    let found = rows(
        &g,
        "CALL db.index.fulltext.queryNodes('docs', $q) YIELD node, score RETURN node.name, score",
        BTreeMap::from([("q".to_string(), Value::Str("beta7".into()))]),
    );
    assert_eq!(found.len(), 1, "the fulltext search answers: {found:?}");
    let r = g.memory_report();
    assert_eq!(r.text_indexes, 1, "the fulltext index is held, and counted: {r:?}");
    let fulltext = r.text_index_bytes;
    // A posting is its term's string, its document's key and a count inline:
    // forty bytes at the least, before the term's own bytes.
    assert!(fulltext >= DOCS * 4 * 40, "a fulltext index of {} postings is counted at {fulltext} bytes", DOCS * 4);

    ddl(&g, "CREATE TRIGRAM INDEX doc_path FOR (d:Doc) ON (d.path)");
    let found = rows(&g, "MATCH (d:Doc) WHERE d.path CONTAINS 'ordinary0007.' RETURN count(d)", BTreeMap::new());
    assert_eq!(found, vec![vec![Value::Int(1)]], "the trigram search answers");
    // The fulltext index asked for again: a declaration may let go of what
    // was held, and this is about what is counted while both are.
    let again = rows(
        &g,
        "CALL db.index.fulltext.queryNodes('docs', $q) YIELD node, score RETURN node.name, score",
        BTreeMap::from([("q".to_string(), Value::Str("gamma9".into()))]),
    );
    assert_eq!(again.len(), 1, "the fulltext search answers again: {again:?}");
    let r = g.memory_report();
    assert_eq!(r.text_indexes, 2, "the trigram index is held beside it, and counted: {r:?}");
    // Each path holds at least its ten characters that differ from every
    // other's, a pair of sixteen bytes at the least each.
    assert!(
        r.text_index_bytes >= fulltext + DOCS * 10 * 16,
        "a trigram index over {DOCS} paths adds {} bytes to the count",
        r.text_index_bytes - fulltext
    );
}

/// A DEGREE TABLE IS COUNTED AT WHAT IT ALLOCATES: a count for every node id
/// up to the highest.
#[test]
fn a_degree_table_a_graph_holds_is_counted_at_what_it_allocates() {
    const PAIRS: i64 = 500;
    let g = graph();
    rows(
        &g,
        "UNWIND range(1, $n) AS i CREATE (:A {k: i})-[:LINK]->(:B {k: i})",
        BTreeMap::from([("n".to_string(), Value::Int(PAIRS))]),
    );
    assert_eq!(g.memory_report().degree_tables, 0, "the premise: no degree was asked");
    let found = rows(&g, "MATCH (a:A {k: 9}) RETURN id(a) AS id", BTreeMap::new());
    let Value::Int(node) = found[0][0] else {
        panic!("an id: {found:?}");
    };
    g.set_degree_table_after(0);
    assert_eq!(g.count_adjacent_memo(node as u64, Dir::Both, &None), 1, "the node's degree");
    let r = g.memory_report();
    assert_eq!(r.degree_tables, 1, "the table the count built is held, and counted: {r:?}");
    assert!(
        r.degree_table_bytes >= 2 * PAIRS as usize * std::mem::size_of::<u32>(),
        "a degree table over {} nodes is counted at {} bytes",
        2 * PAIRS,
        r.degree_table_bytes
    );
}

/// THE CHANGE LOGS ARE COUNTED AS `Graph::change_log_entries_held` COUNTS
/// THEM: every entry the label, property and adjacency logs hold, at its
/// size in the log.
#[test]
fn the_change_logs_a_graph_holds_are_counted_as_their_entries_are() {
    let g = graph();
    for i in 0..600 {
        let mut props = BTreeMap::new();
        props.insert("path".to_string(), Value::Str(format!("/srv/files/ordinary{i:04}.txt")));
        g.create_node(&["File".to_string()], &props).expect("a node");
    }
    // An index over the property, held: the writes after it are recorded for
    // its catch-up.
    ddl(&g, "CREATE TRIGRAM INDEX file_path FOR (f:File) ON (f.path)");
    let found = rows(&g, "MATCH (f:File) WHERE f.path CONTAINS 'ordinary0007.' RETURN count(f)", BTreeMap::new());
    assert_eq!(found, vec![vec![Value::Int(1)]]);
    rows(&g, "MATCH (f:File) SET f.path = f.path + '.bak'", BTreeMap::new());
    let (r, held) = (g.memory_report(), g.change_log_entries_held());
    assert_eq!(r.change_log_entries, held.label_entries + held.prop_entries + held.adj_entries, "{r:?}");
    assert_eq!(r.change_log_bytes, held.label_bytes + held.prop_bytes + held.adj_bytes, "{r:?}");
    assert!(r.change_log_entries > 0, "six hundred writes to an indexed property left no entry in a log: {r:?}");
    assert!(r.change_log_bytes > 0, "{r:?}");
}

/// THE PER-NODE ADJACENCY SNAPSHOTS ARE COUNTED AT WHAT THEY ALLOCATE. A
/// probe between two bound nodes, where no table answers, reads one node's
/// rows of a side and keeps them: sixty-five thousand of them at most, of
/// whatever length. A hundred people who each know the next two; no hop
/// has run, so no table is held.
#[test]
fn the_per_node_adjacency_snapshots_a_graph_holds_are_counted() {
    let g = graph();
    rows(&g, "UNWIND range(0, 99) AS i CREATE (:P {id: i})", BTreeMap::new());
    rows(
        &g,
        "UNWIND range(0, 99) AS i UNWIND [1, 2] AS d MATCH (a:P {id: i}), (b:P {id: (i + d) % 100}) CREATE \
         (a)-[:KNOWS]->(b)",
        BTreeMap::new(),
    );
    let id_of = |k: i64| -> u64 {
        let found = rows(&g, "MATCH (p:P {id: $k}) RETURN id(p)", BTreeMap::from([("k".to_string(), Value::Int(k))]));
        match found[0][0] {
            Value::Int(n) => n as u64,
            ref other => panic!("an id: {other:?}"),
        }
    };
    let (seven, eight, fifty) = (id_of(7), id_of(8), id_of(50));
    assert_eq!(g.memory_report().adjacency_snapshots, 0, "the premise: nothing was probed");
    let knows = ["KNOWS".to_string()];
    let (answers, trace) = engram_observe::with_trace(|| {
        (
            g.adjacency_probe(seven, Dir::Out, &knows, eight).expect("the probe"),
            g.adjacency_probe(seven, Dir::Out, &knows, fifty).expect("the probe"),
        )
    });
    assert_eq!(answers, (true, false), "7 knows 8 and does not know 50");
    assert_eq!(
        trace.counters().get("graph.adjacency snapshots built").copied().unwrap_or(0),
        1,
        "the premise: one node's rows of one side were read once, for both probes: {:#?}",
        trace.counters()
    );
    let r = g.memory_report();
    assert_eq!(r.adjacency_snapshots, 1, "the snapshot the probes kept is counted: {r:?}");
    // The node's rows of that side: the two it knows, a type and a peer each.
    assert!(
        r.adjacency_snapshot_bytes >= 2 * std::mem::size_of::<(u32, u64)>(),
        "a snapshot of two rows is counted at {} bytes",
        r.adjacency_snapshot_bytes
    );
}

/// A RELATIONSHIP POPULATION IS COUNTED AT ITS IDS, TYPES AND ENDS: every
/// relationship of a set of types, kept for the next export or scan of
/// them, thirty-two populations at most, of whatever length.
#[test]
fn a_relationship_population_a_graph_holds_is_counted_at_its_ids_types_and_ends() {
    const PAID: usize = 300;
    let g = graph();
    rows(
        &g,
        "UNWIND range(1, $n) AS i CREATE (:Payer {k: i})-[:PAID {amount: i}]->(:Payee {k: i})",
        BTreeMap::from([("n".to_string(), Value::Int(PAID as i64))]),
    );
    assert_eq!(g.memory_report().rel_populations, 0, "the premise: no population was asked for");
    let exported = rows(&g, "CALL engram.export.relationships('PAID') YIELD id RETURN id", BTreeMap::new());
    assert_eq!(exported.len(), PAID, "the export answers");
    let r = g.memory_report();
    assert_eq!(r.rel_populations, 1, "the population the export built is held, and counted: {r:?}");
    let each = std::mem::size_of::<u64>() + std::mem::size_of::<u32>() + std::mem::size_of::<(u64, u64)>();
    assert_eq!(r.rel_population_bytes, PAID * each, "an id, a type and two ends a relationship: {r:?}");
}
