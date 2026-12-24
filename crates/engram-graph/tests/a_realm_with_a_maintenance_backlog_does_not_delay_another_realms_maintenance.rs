#![allow(clippy::disallowed_methods)]
//! One realm's derived-structure maintenance does not hold another's
//! (remediation plan L9).
//!
//! Writing a graph's derived sidecar, and adopting one at open, were
//! serialised across the PROCESS by one lock, held from the vintage check to
//! the rename: at SF1 a sidecar is 1.69 GB and its write or adoption takes
//! tens of seconds, and every other tenant's graph opened meanwhile waited for
//! it before it could serve — a backlog in one realm became a stall in all of
//! them. What the lock protects is one sidecar: two persists of the same
//! graph racing on its vintage, or a tick landing in the middle of that
//! graph's adoption (`a_tick_during_adoption_waits_and_leaves_the_whole_file`
//! still holds). So it is held per sidecar now, and here realm 2's graph is
//! opened and adopts its sidecar while realm 1's adoption is held open in the
//! middle.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_cypher::parse_statement;
use engram_graph::{Dir, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let mut p = std::env::temp_dir();
        p.push(format!("engram-l9-{tag}-{}", std::process::id()));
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

fn stmt(g: &Graph, src: &str) {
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

fn graph_in(store: &Store, realm: u32) -> Arc<Graph> {
    Arc::new(Graph::new(store.clone(), Realm(realm), Namespace(1)))
}

/// A star in `g`, sealed in parts so a compaction has segments to merge, its
/// adjacency and membership built, then written past what was built, so the
/// compaction's publish wins and its sidecar records what was served.
fn build_and_warm(g: &Graph, s: &Store) {
    g.set_degree_table_after(0);
    for i in 0..24i64 {
        stmt(g, &format!("CREATE (:P {{id: {i}}})"));
        if i % 8 == 7 {
            s.seal();
        }
    }
    for i in 1..24i64 {
        stmt(g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
        if i % 8 == 0 {
            s.seal();
        }
    }
    s.seal();
    let _ = g.members(Some("P")).expect("members P");
    let r = g.type_tokens_peek(&["R".to_string()]);
    for i in 0..32u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &None);
        let _ = g.adjacent_slim(i, Dir::In, &None);
        let _ = g.adjacent_slim(i, Dir::Out, &r);
    }
    for i in 24..32i64 {
        stmt(g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
}

#[test]
fn a_realm_with_a_maintenance_backlog_does_not_delay_another_realms_maintenance() {
    let dir = TmpDir::new("adopt");
    let store = Store::new();
    let (one, two) = (graph_in(&store, 1), graph_in(&store, 2));
    build_and_warm(&one, &store);
    build_and_warm(&two, &store);
    store.seal();
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    engram_graph::compact_paged_emitting(&[Arc::clone(&one), Arc::clone(&two)], &store, dir.path(), &cache)
        .expect("compaction");
    drop((one, two));
    // Each realm's sidecar adopts on its own.
    assert!(graph_in(&store, 1).adopt_derived_sidecar(dir.path()) > 1, "realm 1's sidecar holds its bases");
    let alone = graph_in(&store, 2).adopt_derived_sidecar(dir.path());
    assert!(alone > 0, "realm 2's sidecar holds its bases");

    // Realm 1 restarts and adopts; held open after its first record, as a
    // 1.69 GB adoption is for tens of seconds. Realm 2's graph is opened then.
    let one = graph_in(&store, 1);
    let mut theirs: Option<(bool, usize)> = None;
    one.adopt_derived_sidecar_observing(dir.path(), &mut |i, _| {
        if i != 0 {
            return;
        }
        let two = graph_in(&store, 2);
        let d = dir.path().to_path_buf();
        let h = std::thread::spawn(move || two.adopt_derived_sidecar(&d));
        let deadline = Instant::now() + Duration::from_secs(10);
        while !h.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let finished = h.is_finished();
        // One still waiting is left to finish once realm 1's adoption lets go.
        let adopted = if finished { h.join().expect("realm 2's adoption") } else { 0 };
        theirs = Some((finished, adopted));
    });
    let (finished, adopted) = theirs.expect("realm 1's adoption reached its first record");
    assert!(
        finished,
        "realm 2's graph could not adopt its own sidecar while realm 1's adoption was in progress: \
         one realm's maintenance held every other realm's behind it"
    );
    assert_eq!(adopted, alone, "and it adopted what it adopts alone");
}
