#![allow(clippy::disallowed_methods)]
//! A graph whose wide records are sealed in chunks answers as one whose
//! records are each sealed in one envelope (ledger L-2338).
//!
//! A paged segment's projected read of a record sealed in chunks hands the
//! engine only the properties it asked for (`Projected::Columns`), which a
//! paged segment never did before. The same graph is written to two paged
//! stores sealed at rest, one sealing wide records in chunks and one not,
//! and every read here — a property, the node whole, a relationship's
//! property and the relationship whole, a constraint's seek, an application's
//! wait sweep — answers alike in both (the security session's review).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let d = std::env::temp_dir().join(format!(
            "engram-wide-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        TmpDir(d)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

fn run(g: &Graph, q: &str, p: &BTreeMap<String, Value>) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, p.clone()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
}

fn rows(g: &Graph, q: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let (r, t) = engram_observe::with_trace(|| run_query(g, &s, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run `{q}`: {e}")).rows, t.counters().clone())
}

/// Sixty executions with two blobs of 20 KB each and a status, unique by
/// `chestnut_crest`; forty waits naming them; each wait linked to its
/// execution by a relationship that carries a 20 KB note. Sealed in a paged
/// segment of `dir`, wide records in chunks where `chunked`.
fn graph(dir: &Path, chunked: bool) -> (Graph, Store) {
    let ar = AtRest::new(ring(), Arc::new(|| 1_000));
    ar.set_seal_wide_records_in_chunks(chunked);
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(dir, 64 << 20, &dir.join("engram.wal"), Some(ar)).expect("open");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let blob = BTreeMap::from([("blob".to_string(), Value::Str("b".repeat(20_000)))]);
    run(&g, "CREATE CONSTRAINT ex_id FOR (e:Heron) REQUIRE e.chestnut_crest IS UNIQUE", &BTreeMap::new());
    run(
        &g,
        "UNWIND range(0, 59) AS k CREATE (:Heron {chestnut_crest: 'ex-' + toString(k), k: k, input: $blob, \
         status: CASE WHEN k % 3 = 0 THEN 'completed' ELSE 'running' END, state: $blob + toString(k)})",
        &blob,
    );
    run(
        &g,
        "UNWIND range(0, 39) AS k MATCH (e:Heron {chestnut_crest: 'ex-' + toString(k + 10)}) \
         CREATE (:Wait {k: k, chestnutGirth: e.chestnut_crest})-[:FOR {k: k, note: $blob + toString(k)}]->(e)",
        &blob,
    );
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, &cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
    assert_eq!(store.resident_segment_count(), 0, "every record in a paged segment");
    (g, store)
}

const CHUNKS: &str = "store.projected reads served from the chunks they read";

#[test]
fn every_read_answers_alike_whether_wide_records_are_sealed_in_chunks_or_not() {
    let (a, b) = (TmpDir::new("one"), TmpDir::new("chunked"));
    let (one, _s1) = graph(a.path(), false);
    let (chunked, _s2) = graph(b.path(), true);
    let mut served = 0;
    for q in [
        "MATCH (e:Heron) RETURN e.k AS k, e.status AS s ORDER BY k",
        "MATCH (e:Heron) WHERE e.k < 4 RETURN e ORDER BY e.k",
        "MATCH (e:Heron) WHERE e.k = 7 RETURN properties(e) AS p, labels(e) AS l",
        "MATCH (e:Heron {chestnut_crest: 'ex-27'}) RETURN e.status AS s, e.k AS k",
        "MATCH (e:Heron {chestnut_crest: 'ex-27'}) RETURN e",
        "MATCH (w:Wait)-[r:FOR]->(e:Heron) RETURN w.k AS k, r.k AS rk, e.status AS s ORDER BY k",
        "MATCH (:Wait {k: 3})-[r:FOR]->() RETURN r",
        "MATCH (w:Wait) WHERE NOT EXISTS { MATCH (e:Heron {chestnut_crest: w.chestnutGirth}) \
         WHERE e.status IN ['completed', 'failed'] } RETURN w.k AS k ORDER BY k",
        "MATCH (e:Heron) WHERE e.status = 'running' RETURN count(e) AS n, sum(size(e.state)) AS bytes",
    ] {
        let (want, wc) = rows(&one, q);
        let (got, gc) = rows(&chunked, q);
        assert!(!want.is_empty(), "the premise: `{q}` answers something");
        assert_eq!(got, want, "`{q}` answered otherwise sealed in chunks");
        assert_eq!(wc.get(CHUNKS).copied().unwrap_or(0), 0, "`{q}`: chunks read where none were sealed");
        served += gc.get(CHUNKS).copied().unwrap_or(0);
    }
    assert!(served > 0, "no read was served from chunks: the chunked store's reads took no new path");
}
