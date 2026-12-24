#![allow(clippy::disallowed_methods)]
//! A paged compaction gives its emission's reservation back once every base
//! it emitted is published, before it persists them (ledger L-2162).
//!
//! A compaction that emits the derived bases reserves, under the build
//! budget, what the structures it rebuilds hold published: the second copy
//! it builds beside them (ledger L-2130). It held that reservation until
//! every graph's bases were published AND persisted — each persist a sidecar
//! paced to the store's volume, tens of seconds at a loaded server's scale — while
//! the bases, published, were the process's memory and in the governor's
//! sample: counted twice. On a loaded server (build 1034) a composite
//! index a write had left stale, `(:Gorse).(orgId, repoId,
//! branch)`, about a megabyte, was declined at every seek of a compaction's
//! last 30 s, decline #3,000 to #36,000 at about 1,200 a second, beside 5.5
//! to 6.6 GB reserved by builds in flight, and each statement scanned its
//! label instead; about 114,000 at another compaction's end.
//!
//! Here the composite is left stale by a write before a compaction, and at
//! the compaction's first persist the governor's sample is set where the
//! derivation fits with the compaction's reservation given back and not
//! beside it: its seek is served by the index.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_statement};
use engram_graph::interp::{MEMORY_CACHE_ROOM_MB, MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{Dir, Graph, builds_in_flight, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-compaction-given-back-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One statement in its own transaction, as the Bolt loop runs it.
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

/// The nodes of `:C`: the composite's derivation over them reserves about
/// two megabytes, more than a small build's mebibyte under the test's
/// ceiling.
const ROWS: i64 = 15_000;

/// The ceiling the test sets, in MiB, whose low-water mark, 800 MiB, builds
/// are held to; and the governor's sample it sets at the persist: the
/// derivation fits under the mark, and not beside the compaction's 64 MiB
/// reservation for its merge and more for its bases.
const CEILING_MB: u64 = 1000;
const SAMPLE_MB: u64 = 760;

/// The composite's seek of `(a, b)`.
fn seek(g: &Graph, a: &str, b: &str) -> Option<Vec<u64>> {
    g.index_probe_composite("C", &["a".to_string(), "b".to_string()], &[Value::Str(a.into()), Value::Str(b.into())], None)
        .expect("a seek")
}

/// A COMPACTION'S RESERVATION IS GIVEN BACK BEFORE ITS PERSISTS, AND A STALE
/// COMPOSITE IS DERIVED AGAIN THERE. A paged store's graph has published
/// adjacency tables, which the compaction emits again, and a declared
/// composite over `:C`, left stale by a write. At the compaction's first
/// persist, with the governor's sample at 760 of a 1,000 MiB ceiling, the
/// builds in flight no longer hold the compaction's reservation, and the
/// composite's seek is served by the index derived again; held there, the
/// reservation took the derivation past the low-water mark, and the seek
/// was left to scan.
#[test]
fn a_stale_composite_sought_at_a_compactions_persist_is_derived_again_not_scanned() {
    let dir = TmpDir::new("persist");
    let store = Store::new();
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    stmt(&g, "UNWIND range(0, 199) AS i CREATE (:P {id: i})");
    stmt(&g, "MATCH (a:P), (b:P) WHERE b.id = (a.id + 1) % 200 CREATE (a)-[:R]->(b)");
    stmt(&g, &format!("UNWIND range(1, {ROWS}) AS i CREATE (:C {{a: 'a' + toString(i % 97), b: 'b' + toString(i)}})"));
    let ddl = engram_cypher::parse_any("CREATE INDEX c_ab FOR (n:C) ON (n.a, n.b)").expect("parse");
    engram_graph::run_stmt(&g, &ddl, BTreeMap::new()).expect("declare the composite");
    store.seal();
    g.set_degree_table_after(0);
    let ids = g.members(Some("P")).expect("members P").to_arc_vec();
    for &id in ids.iter() {
        let _ = g.adjacent_slim(id, Dir::Out, &None);
    }
    assert!(g.memory_report().adjacency_bytes > 0, "the fixture: published adjacency tables to emit");
    assert_eq!(seek(&g, "a1", "b1").map(|v| v.len()), Some(1), "the fixture: the composite, derived");
    // A write to its components leaves it stale: its next seek derives it again.
    stmt(&g, "CREATE (:C {a: 'new', b: 'new'})");
    store.seal();
    let cache = store.into_paged(&dir.0, 8 << 20).expect("into_paged");
    assert!(store.segment_count() >= 2, "the fixture: segments for the merge");

    let was = (
        MEMORY_MAX_MB.swap(CEILING_MB, Relaxed),
        MEMORY_RSS_MB.swap(0, Relaxed),
        MEMORY_CACHE_ROOM_MB.swap(0, Relaxed),
        MEMORY_PUBLISHED_SINCE_SAMPLE.swap(0, Relaxed),
    );
    let before = builds_in_flight();
    let seen = Arc::new(Mutex::new(None));
    let at = Arc::clone(&seen);
    let hooked = Arc::clone(&g);
    store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
        let mut seen = at.lock().unwrap_or_else(|e| e.into_inner());
        if phase == "compaction sidecar persisting" && seen.is_none() {
            MEMORY_RSS_MB.store(SAMPLE_MB, Relaxed);
            let building = builds_in_flight();
            *seen = Some((building, seek(&hooked, "new", "new")));
        }
    })));
    let r = engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, &dir.0, &cache);
    store.set_phase_hook(None);
    MEMORY_MAX_MB.store(was.0, Relaxed);
    MEMORY_RSS_MB.store(was.1, Relaxed);
    MEMORY_CACHE_ROOM_MB.store(was.2, Relaxed);
    MEMORY_PUBLISHED_SINCE_SAMPLE.store(was.3, Relaxed);
    r.expect("compaction");
    let (building, sought) = seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .expect("the compaction persisted its bases: the hook ran");
    assert!(
        building.bytes <= before.bytes,
        "at the compaction's first persist the builds in flight reserved {} bytes against {} before it: the \
         compaction's reservation for the bases it had published was still held",
        building.bytes,
        before.bytes
    );
    assert_eq!(
        sought.map(|v| v.len()),
        Some(1),
        "a seek of the stale composite at the compaction's persist was not served by the index: its derivation \
         was declined beside the compaction's reservation, and the statement would scan"
    );
}
