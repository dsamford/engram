//! AN INDEX OVER RELATIONSHIPS IS SPEED, NOT ANSWERS: the memory reclaim lets go of it with the declared
//! indexes, once no statement has sought it within the hot window, and a statement after that has the
//! rows it had and makes it again.
//!
//! One test in this file, since it sets the process's own limits.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::{Graph, RECLAIM_HOT_EPOCHS, RECLAIM_SMALL_FLOOR, ReclaimRung, advance_use_epoch, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Counts = BTreeMap<String, u64>;

const SOUGHT: &str = "interp.relationships sought by a declared index";
const BUILT: &str = "graph.relationship index built";
const HOT: u32 = 10;

fn run(g: &Graph, src: &str) -> (Vec<Vec<Value>>, Counts) {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    engram_observe::with_counters(|| run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows)
}

#[test]
fn an_index_over_relationships_goes_once_it_is_cold_and_comes_back_with_the_same_rows() {
    // With a ceiling a statement has a meter, and what it seeks is stamped.
    MEMORY_MAX_MB.store(100_000, Relaxed);
    RECLAIM_SMALL_FLOOR.store(1_024, Relaxed);
    RECLAIM_HOT_EPOCHS.store(HOT, Relaxed);
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX link_p FOR ()-[r:LINK]-() ON (r.p)");
    run(&g, "CREATE (a:From), (b:To) WITH a, b UNWIND range(1, 3000) AS i CREATE (a)-[:LINK {k: i, p: i % 600}]->(b)");
    let ask = "MATCH ()-[r:LINK {p: 5}]->() RETURN r.k AS k ORDER BY k";
    let (rows, c) = run(&g, ask);
    assert_eq!((rows.len(), c.contains_key(SOUGHT)), (5, true), "the premise: by the index");
    let declared = || g.reclaimable().at(ReclaimRung::DeclaredIndexes);

    assert_eq!(declared(), 0, "sought within the hot window, and offered as cold");
    assert_eq!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 0, "a hot index went with the cold");
    for _ in 0..=HOT {
        advance_use_epoch();
    }
    let cold = declared();
    assert!(cold > 0, "the reclaim is not told of an index over relationships");
    let gone = g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX);
    assert_eq!((gone.structures, gone.freed), (1, cold));
    assert_eq!(declared(), 0, "let go of, and offered again");

    let (again, c) = run(&g, ask);
    assert_eq!(again, rows, "the rows are not what they were before the index went");
    assert_eq!((c.contains_key(SOUGHT), c.get(BUILT)), (true, Some(&1)), "made again by the seek that wants it");
}
