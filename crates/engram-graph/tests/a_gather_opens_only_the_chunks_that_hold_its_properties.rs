#![allow(clippy::disallowed_methods)]
//! The columns a statement reads of records sealed at rest in chunks are read from the chunks that hold them (ledger
//! L-2363), and answer as the columns of records each sealed in one envelope.
//!
//! A loaded server's bramble listings read `status`, `errors` and `context` of 92k brambles through a column
//! scan of the label and a gather of a population, each of which opened every record whole: `results` too, 19 KB on
//! average and up to 86 MB, which no listing reads (p50 1.4 s against Neo4j's 59 ms). L-2338's chunks reached single
//! projected reads only. Here the same graph is written to two paged stores sealed at rest, one sealing wide records
//! in chunks and one not; four statements answer the same in both, while the chunked store's reads leave the
//! `results` chunks sealed. (The store's own test, a_gather_and_a_column_scan_open_only_the_chunks_they_want, holds
//! the gather and the scan apart.)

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
            "engram-gather-{tag}-{}-{}",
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

/// Ninety brambles, a status index, and on each a `results` of 64 KB beside small `errors`, `context` and
/// `node_states`, as a loaded server's are shaped; sealed in a paged segment of `dir`, wide records in chunks where
/// `chunked`.
fn graph(dir: &Path, chunked: bool) -> (Graph, Store) {
    let ar = AtRest::new(ring(), Arc::new(|| 1_000));
    ar.set_seal_wide_records_in_chunks(chunked);
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(dir, 64 << 20, &dir.join("engram.wal"), Some(ar)).expect("open");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let blob = BTreeMap::from([("blob".to_string(), Value::Str("r".repeat(64_000)))]);
    run(&g, "CREATE INDEX wx_status FOR (e:Bramble) ON (e.status)", &BTreeMap::new());
    run(
        &g,
        "UNWIND range(0, 89) AS k CREATE (:Bramble {chestnut_crest: 'x' + toString(k), \
         status: CASE WHEN k % 3 = 0 THEN 'failed' WHEN k % 5 = 0 THEN 'running' ELSE 'completed' END, \
         errors: CASE WHEN k % 3 = 0 THEN '{\"n1\":\"boom ' + toString(k) + '\"}' ELSE '{}' END, \
         node_states: CASE WHEN k % 5 = 0 THEN '{\"n1\":\"running\"}' ELSE '{\"n1\":\"failed\"}' END, \
         context: '{\"step\":' + toString(k) + '}', results: $blob + toString(k)})",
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

/// The two reads that open a record's chunks for what they want: a column's scan (the label walked in key order, as
/// a small graph's columns are built) and a gather (a population's point reads).
const SCANNED: &str = "store.column scan opened only the chunk that holds its column";
const GATHERED: &str = "store.projected gather opened only the chunks that hold its properties";
const LEFT_SEALED: &str = "store.chunks a projected read left sealed";

#[test]
fn a_gather_answers_alike_and_leaves_the_chunks_it_does_not_want_sealed() {
    let (a, b) = (TmpDir::new("one"), TmpDir::new("chunked"));
    let (one, _s1) = graph(a.path(), false);
    let (chunked, _s2) = graph(b.path(), true);
    let mut gathered = 0;
    let mut left = 0;
    for q in [
        // The listing's shape: a status seek's population, its other properties gathered.
        "MATCH (e:Bramble) WHERE e.status IN ['failed', 'running'] \
         AND NOT coalesce(e.errors, '{}') CONTAINS '\"__hazel__\"' \
         AND (coalesce(e.node_states, '{}') CONTAINS '\"running\"' OR e.status = 'failed') \
         RETURN e.chestnut_crest AS id, e.status AS s, e.context AS c ORDER BY id",
        "MATCH (e:Bramble) WHERE e.status = 'failed' RETURN e.chestnut_crest AS id, e.errors AS err ORDER BY id",
        "MATCH (e:Bramble) WHERE e.status IN ['running'] RETURN count(e.context) AS n, collect(e.chestnut_crest) AS ids",
        // A gather that wants `results` itself answers it whole.
        "MATCH (e:Bramble) WHERE e.status = 'running' RETURN e.chestnut_crest AS id, size(e.results) AS r ORDER BY id",
    ] {
        let (want, wc) = rows(&one, q);
        let (got, gc) = rows(&chunked, q);
        assert!(!want.is_empty(), "the premise: `{q}` answers something");
        assert_eq!(got, want, "`{q}` answered otherwise sealed in chunks");
        for k in [SCANNED, GATHERED] {
            assert_eq!(wc.get(k).copied().unwrap_or(0), 0, "`{q}`: chunks opened where nothing was chunked ({k})");
            gathered += gc.get(k).copied().unwrap_or(0);
        }
        left += gc.get(LEFT_SEALED).copied().unwrap_or(0);
    }
    assert!(gathered > 0, "no scan or gather opened chunks: the columns were not read projected");
    assert!(left > 0, "every chunk was opened: `results` was not left sealed");
}
