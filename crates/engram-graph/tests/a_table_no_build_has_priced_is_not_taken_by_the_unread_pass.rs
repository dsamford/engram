#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A table no build has priced is not taken by the unread pass (the
//! unread-first unit).
//!
//! An unread adjacency table's grace is five times its rebuild time: its own
//! last measured build's, or else its entries at the process's measured rate.
//! A table published with no build of its own measured, as a start adopts its
//! tables from their sidecar or a compaction's fold fills a slot, is priced at
//! the process's rate; while the process has measured no adjacency build at
//! all, it has no rate, and no such table is past its grace. The rate is the
//! process's, so this file holds one test, in a process of its own: nothing
//! has measured a build before it runs.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::interp::{MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{
    Dir, Graph, RECLAIM_HOT_EPOCHS, RECLAIM_SMALL_FLOOR, ReclaimRung, SERVING_SINCE, advance_use_epoch,
    let_go_of_this_threads_adjacency_tables, run_query, run_stmt,
};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The hot window at this scale, in epochs.
const HOT: u32 = 10;
/// Epochs past every grace a priced table here could have.
const FAR: u32 = 3_000;

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-unpriced-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One read statement, metered under the governed ceiling: what it seeks is
/// stamped as sought.
fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

/// One write statement in its own transaction, as the Bolt loop runs it.
fn write(g: &Graph, src: &str) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    match r {
        Ok(_) => g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}")),
        Err(e) => {
            g.rollback_owned(txn);
            panic!("run {src}: {e:?}");
        }
    }
}

/// Every node's neighbourhood out over `t`, read outside any statement: with
/// the degree gate shut it asks for the table, sought by no statement.
fn slim(g: &Graph, t: &str) {
    let tok = g.type_tokens_peek(&[t.to_string()]);
    for i in 0..400 {
        let _ = g.adjacent_slim(i, Dir::Out, &tok);
    }
}

/// The stamp the table out over `t` is published at; `None` when none is.
/// Never builds, and stamps nothing.
fn table_at(g: &Graph, t: &str) -> Option<u64> {
    g.adj_table_parts_for_test(b'O', &g.type_tokens_peek(&[t.to_string()])).map(|p| p.at)
}

/// Move the use epoch on `n` times, as `n` wakes of the server's reclaim.
fn epochs(n: u32) {
    for _ in 0..n {
        advance_use_epoch();
    }
}

/// A TABLE NO BUILD HAS PRICED IS NOT TAKEN BY THE UNREAD PASS. On a paged
/// store of 200 `:P` in a ring of each of two types, with the degree gate
/// shut, a read outside any statement asks for the `:U` table, and a
/// compaction's fold builds it into its empty slot for no statement: unread,
/// and no build of the process measured. `FAR` epochs on it is within its
/// grace, and the unread pass keeps it. A statement then builds the `:R`
/// table, the process's first measured build: the `:U` table is priced at its
/// rate, past its grace, and the pass takes it and keeps `:R`, which a
/// statement read. The `:U` neighbours answer the same.
#[test]
fn a_table_no_build_has_priced_is_not_taken_by_the_unread_pass() {
    let was = (
        MEMORY_MAX_MB.swap(100_000, Relaxed),
        MEMORY_RSS_MB.swap(0, Relaxed),
        MEMORY_PUBLISHED_SINCE_SAMPLE.swap(0, Relaxed),
        RECLAIM_SMALL_FLOOR.swap(1024, Relaxed),
        RECLAIM_HOT_EPOCHS.swap(HOT, Relaxed),
        SERVING_SINCE.swap(0, Relaxed),
    );
    let dir = TmpDir::new("fold");
    let wal = dir.path().join("engram.wal");
    let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    g.set_degree_table_after(u64::MAX);
    write(&g, "UNWIND range(0, 199) AS i CREATE (:P {id: i})");
    store.seal();
    for (t, by) in [("R", 1), ("U", 7)] {
        write(&g, &format!("MATCH (a:P), (b:P) WHERE b.id = (a.id + {by}) % 200 CREATE (a)-[:{t}]->(b)"));
    }
    store.seal();
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    slim(&g, "U");
    let_go_of_this_threads_adjacency_tables();
    assert_eq!((table_at(&g, "R"), table_at(&g, "U")), (None, None), "the fixture: no table was built");

    write(&g, "CREATE (:Z {id: 0})");
    store.seal();
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache).expect("compaction");
    assert!(table_at(&g, "U").is_some(), "the premise: the fold built the :U table asked for with the degree gate shut");
    assert_eq!(table_at(&g, "R"), None, "the premise: the fold built the :R table no read asked for");

    epochs(FAR);
    let unpriced = g.unread_reclaimable();
    assert_eq!(unpriced.adjacency, 0, "a table no build has priced was past its grace: {unpriced:?}");
    assert!(unpriced.in_grace_structures >= 1, "the :U table is not unread within its grace: {unpriced:?}");
    assert_eq!(
        g.reclaim_unread(ReclaimRung::Adjacency, u64::MAX).structures,
        0,
        "the unread pass took a table no build has priced"
    );
    assert!(table_at(&g, "U").is_some(), "the unread pass took the :U table, which no build has priced");

    g.set_degree_table_after(0);
    assert_eq!(run(&g, "MATCH (a:P {id: 1})-[:R]->(b) RETURN b.id"), vec![vec![Value::Int(2)]]);
    let_go_of_this_threads_adjacency_tables();
    assert!(table_at(&g, "R").is_some(), "the fixture: the statement built the :R table");
    let priced = g.unread_reclaimable();
    assert!(priced.adjacency > 0, "priced at the process's rate, the :U table is not past its grace: {priced:?}");
    assert_eq!(
        g.reclaim_unread(ReclaimRung::Adjacency, u64::MAX).structures,
        1,
        "the unread pass did not take the one table priced past its grace"
    );
    assert_eq!(table_at(&g, "U"), None, "the unread pass kept the :U table, priced and past its grace");
    assert!(table_at(&g, "R").is_some(), "the unread pass took the :R table, which a statement read");
    assert_eq!(
        run(&g, "MATCH (a:P {id: 1})-[:U]->(b) RETURN b.id"),
        vec![vec![Value::Int(8)]],
        "the :U neighbours moved after the pass took its table"
    );

    drop(g);
    MEMORY_MAX_MB.store(was.0, Relaxed);
    MEMORY_RSS_MB.store(was.1, Relaxed);
    MEMORY_PUBLISHED_SINCE_SAMPLE.store(was.2, Relaxed);
    RECLAIM_SMALL_FLOOR.store(was.3, Relaxed);
    RECLAIM_HOT_EPOCHS.store(was.4, Relaxed);
    SERVING_SINCE.store(was.5, Relaxed);
}
