//! A walk under `REPEATABLE ELEMENTS` whose upper bound is past all use holds its links on
//! its statement's meter, and is refused past its share; and the row made of a path is held
//! on it from when it is begun, one the WHERE drops as one that is kept.
//!
//! One test in this file, since it sets the process's own limits.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, statement_bytes};
use engram_graph::{Graph, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[test]
fn a_walk_is_refused_past_its_share_by_its_links_and_by_its_row() {
    const SHARE: u64 = 4 * 1024 * 1024;
    MEMORY_MAX_MB.store(1000, Relaxed);
    STATEMENT_POOL.store(SHARE, Relaxed);
    STATEMENT_SHARE_FLOOR.store(SHARE, Relaxed);
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let run = |src: &str| {
        let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
        let params = BTreeMap::from([("text".to_string(), Value::Str("x".repeat(64 * 1024)))]);
        run_stmt(&g, &stmt, params).map(|r| r.rows)
    };
    run("CREATE (a:Item {k: 0}), (a)-[:R]->(a)").expect("made");
    for path in ["(a:Item)-[:R]->{1000000000}(b)", "SHORTEST 2 (a:Item)-[:R]->{1000000000}(b)"] {
        let said = run(&format!("MATCH REPEATABLE ELEMENTS {path} RETURN count(*) AS n"));
        assert!(
            matches!(said, Err(RunError::StatementMemory { .. })),
            "{path}: past its share it is refused: {said:?}"
        );
        assert_eq!(statement_bytes(), 0, "{path}: it is given back");
    }

    // One node of 64 KiB passed 41 times: 2.6 MiB as it is read, and as much again in a path
    // that names it. Neither statement keeps a row.
    run("CREATE (a:Wide {k: 0, t: $text}), (a)-[:R]->(a)").expect("made");
    let read_alone = "(a:Wide) (()-[:R]->(:Wide)){40} (b) WHERE a.k > b.k";
    let copied = "p = (a:Wide) (()-[:R]->(:Wide)){40} (b) WHERE length(p) = 0";
    let count = |path: &str| run(&format!("MATCH REPEATABLE ELEMENTS {path} RETURN count(*) AS n"));
    assert_eq!(count(read_alone).expect("within its share"), [[Value::Int(0)]], "the premise: the nodes fit");
    let said = count(copied);
    assert!(
        matches!(said, Err(RunError::StatementMemory { .. })),
        "the row of a path is charged as it is made: {said:?}"
    );
    assert_eq!(statement_bytes(), 0, "it is given back");
}
