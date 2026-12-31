//! What a MATCH with a repeated part holds as it walks is its statement's: the nodes it keeps, the relationships of
//! the node it stands at and the tables of its search, each for as long as it is held and no longer.
//!
//! One test in this file, since it sets the process's own limits.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak, statement_bytes};
use engram_graph::{Graph, RunError, SlimAdj, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MIB: u64 = 1024 * 1024;

fn share_of(bytes: u64) {
    MEMORY_MAX_MB.store(1000, Relaxed);
    STATEMENT_POOL.store(bytes, Relaxed);
    STATEMENT_SHARE_FLOOR.store(bytes, Relaxed);
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let params = BTreeMap::from([("text".to_string(), Value::Str("x".repeat(64 * 1024)))]);
    run_stmt(g, &stmt, params).map(|r| r.rows)
}

/// The most `q` held by its meter; it finds nothing, so no row of it is held.
fn peak(g: &Graph, q: &str) -> u64 {
    let rows = run(g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    assert_eq!(rows, vec![vec![Value::Int(0)]], "`{q}` finds nothing");
    last_statement_peak()
}

fn hub(leaves: u64, props: &str) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:Hub {k: 0})").expect("made");
    run(
        &g,
        &format!("MATCH (h:Hub) UNWIND range(1, {leaves}) AS i CREATE (h)-[:R {{k: i}}]->(:Leaf {props})"),
    )
    .expect("made");
    g
}

fn is_refused(g: &Graph, q: &str) {
    let said = run(g, q);
    assert!(
        matches!(said, Err(RunError::StatementMemory { .. })),
        "past its share it is refused: {said:?}"
    );
    assert_eq!(statement_bytes(), 0, "it is given back");
}

#[test]
fn a_walk_is_charged_its_nodes_its_relationships_and_its_tables() {
    let none = "WHERE length(p) > 100 RETURN count(*) AS n";
    let shortest = format!("MATCH p = SHORTEST 1 (h:Hub)-[:R]->+(b) {none}");
    share_of(512 * MIB);

    // Two hundred nodes of 64 KiB, 12.5 MiB, each kept until the search ends.
    let wide = hub(200, "{t: $text}");
    for (when, q) in [
        (
            "as a link is made",
            format!("MATCH p = SHORTEST 1 (h:Hub) ((x)-[:R]->(y:Leaf))+ (b) {none}"),
        ),
        ("once a path is whole", shortest.clone()),
    ] {
        let told = peak(&wide, &q);
        assert!(
            told >= 11 * MIB,
            "a node read {when} is the statement's while it is kept: {told} bytes at the most"
        );
    }
    // One path after another holds one path's nodes.
    let told = peak(&wide, &format!("MATCH p = (h:Hub) ((x)-[:R]->(y))+ (b) {none}"));
    assert!(
        told < 2 * MIB,
        "what a walk has let go of is given back: {told} bytes at the most"
    );
    // Sixty rows of the first path stand while the second is walked, each with its leaf in two of its names: 7.5 MiB.
    // The second's one path has 65 nodes, 4 MiB, and its row copies them for two names, 8 MiB more while it is made.
    // Each is told alone first, so that neither passes for the two together.
    let two = hub(60, "{t: $text}");
    run(&two, "UNWIND range(0, 64) AS i CREATE (:Bead {k: i, t: $text})").expect("made");
    run(
        &two,
        "UNWIND range(0, 63) AS i MATCH (a:Bead {k: i}), (b:Bead {k: i + 1}) CREATE (a)-[:S]->(b)",
    )
    .expect("made");
    let leaves = "(h:Hub) ((x)-[:R]->(y))+ (b)";
    let beads = "(c:Bead {k: 0}) ((z)-[:S]->(w)){64} (d)";
    let one_bead_on = "(c:Bead {k: 63}) ((z)-[:S]->(w)){1} (d)";
    let nothing = "WHERE size(z) > 100 RETURN count(*) AS n";
    let rows_before = peak(&two, &format!("MATCH {leaves}, {one_bead_on} {nothing}"));
    let long_path = peak(&two, &format!("MATCH {beads} {nothing}"));
    assert!(
        rows_before >= 6 * MIB && long_path >= 6 * MIB,
        "the control: each alone is a large part of the two: {rows_before} and {long_path} bytes at the most"
    );
    let told = peak(&two, &format!("MATCH {leaves}, {beads} {nothing}"));
    assert!(
        told >= rows_before.max(long_path) + 5 * MIB,
        "the rows of the paths before are held beside a path: {told} bytes at the most, where the rows alone \
         are {rows_before} and the path alone {long_path}"
    );
    share_of(8 * MIB);
    is_refused(&wide, &shortest);
    share_of(512 * MIB);

    // Forty thousand relationships of one node, none of which is walked.
    let n = 40_000u64;
    let many = hub(n, "");
    let gathered = n * std::mem::size_of::<SlimAdj>() as u64;
    let looked_at = "MATCH p = SHORTEST 1 (h:Hub)-[:R {k: 0}]->+(b) RETURN count(*) AS n";
    for whence in ["the store", "a table"] {
        let told = peak(&many, looked_at);
        assert!(
            told >= gathered,
            "relationships gathered from {whence} are the statement's: {told} bytes of {gathered}"
        );
        many.set_degree_table_after(0);
    }

    // The same links in both, and in the first a table of the nodes it has met.
    let (remembers, forgets) = (
        peak(&many, &shortest),
        peak(&many, &shortest.replace("SHORTEST 1", "SHORTEST 2")),
    );
    assert!(
        remembers >= forgets + n * 24,
        "a search's tables are the statement's: {remembers} bytes with one, {forgets} without"
    );
    share_of(MIB / 2);
    is_refused(&many, looked_at);
}
