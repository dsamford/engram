#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! The seeds the `derived_sidecar_decode` fuzz target starts from: the
//! derived-structure sidecar a compaction of a paged store writes for the
//! graph the target reads it as — adjacency tables of two relationship
//! types, typed and untyped, and a label's membership — and the sidecar the
//! next persist writes once more rows have landed, which holds the
//! membership of every node in its record of its own kind too, committed as
//! `fuzz/corpus/derived_sidecar_decode/*.seed` (ledger L-839), and each
//! read back here as the target reads it.
//!
//! A sidecar is adopted at boot instead of a rebuild, so its bytes are read
//! before anything vouches for them; from these the fuzzer mutates the
//! footer, the table of contents and the records the reader must check. The
//! store's clock and its sealed set are its own, with no wall clock in them,
//! so the committed files are pinned byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_cypher::parse_statement;
use engram_graph::derived_sidecar::{read_back, sidecar_path};
use engram_graph::{Dir, Graph, run_query};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::Store;

/// The graph the target reads every input as: realm 7, namespace 1, by the
/// key prefix it names its sidecar by and binds into the sidecar's table of
/// contents, its index rows' (`fuzz/fuzz_targets/derived_sidecar_decode.rs`).
fn prefix() -> Vec<u8> {
    let mut out = Vec::new();
    KeyPrefix {
        realm: Realm(7),
        namespace: Namespace(1),
        kind: Kind::INDEX_ENTRY,
        partition: Partition(0),
    }
    .encode_into(&mut out);
    out
}

/// A seed: its file name without `.seed`, and its bytes.
struct Seed {
    name: &'static str,
    bytes: Vec<u8>,
}

/// A directory of its own, removed after the test.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-dsc-seeds-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("a directory");
        TmpDir(p)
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

/// Every out- and in-neighbourhood, typed and untyped, the label's
/// membership and the membership of every node, built so the persist has
/// them to write: the last in the record of its own kind a persist writes it
/// in, which a compaction never writes (ledger L-2009).
fn warm(g: &Graph) {
    g.set_degree_table_after(0);
    let _ = g.members(Some("P")).expect("members P");
    let _ = g.members(None).expect("every node");
    let r = g.type_tokens_peek(&["R".to_string()]);
    for i in 0..32u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &None);
        let _ = g.adjacent_slim(i, Dir::In, &None);
        let _ = g.adjacent_slim(i, Dir::Out, &r);
    }
}

/// The footer's sealed-set id, as the target reads it: the vintage a reader
/// is asked to open the file at, after the stamp at the head of the 76-byte
/// footer, little-endian.
fn vintage(bytes: &[u8]) -> u64 {
    bytes
        .get(bytes.len().saturating_sub(76)..)
        .and_then(|f| f.get(8..16))
        .map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
}

/// Every seed: the sidecar a compaction writes, and the one the next
/// persist writes after more rows land.
fn seeds() -> Vec<Seed> {
    let dir = TmpDir::new("write");
    let store = Store::new();
    let g = Arc::new(Graph::new(store.clone(), Realm(7), Namespace(1)));
    g.set_degree_table_after(0);
    for i in 0..24i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        if i % 8 == 7 {
            store.seal();
        }
    }
    for i in 1..24i64 {
        stmt(&g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    for i in 1..12i64 {
        stmt(&g, &format!("MATCH (a:P {{id: {i}}}), (b:P {{id: {}}}) CREATE (a)-[:S]->(b)", (i + 5) % 24));
    }
    store.seal();
    warm(&g);
    for i in 24..32i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(&g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    store.seal();
    let cache = store.into_paged(&dir.0, 8 << 20).expect("into_paged");
    engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, &dir.0, &cache).expect("a compaction");
    let path = sidecar_path(&dir.0, &prefix());
    let compacted = std::fs::read(&path).expect("the compaction wrote the graph's sidecar");
    // More rows, sealed and compacted again: the next persist writes the
    // sidecar afresh, at the new sealed set's vintage.
    for i in 32..40i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(&g, &format!("MATCH (a:P {{id: {i}}}), (b:P {{id: 1}}) CREATE (a)-[:S]->(b)"));
    }
    store.seal();
    engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, &dir.0, &cache).expect("a second compaction");
    warm(&g);
    // A stop's persist, which the growth interval does not hold back: the
    // tick's form, at the second of the compaction's own persist, deferred,
    // and left the compaction's file in its place.
    assert!(g.persist_derived_at_stop(&dir.0, 0), "the next persist wrote nothing");
    let persisted = std::fs::read(&path).expect("the graph's sidecar");
    vec![
        Seed {
            name: "what-a-compaction-writes",
            bytes: compacted,
        },
        Seed {
            name: "what-the-next-persist-writes",
            bytes: persisted,
        },
    ]
}

/// Where the target's seeds are committed.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/derived_sidecar_decode")
}

/// The `.seed` files committed, by name.
fn committed() -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(corpus()) else {
        return out;
    };
    for path in entries.flatten().map(|e| e.path()) {
        if path.extension().is_some_and(|e| e == "seed") {
            let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string();
            out.insert(name, std::fs::read(&path).expect("read a seed"));
        }
    }
    out
}

/// The seeds the fuzzer starts from are the ones written here, name for name
/// and byte for byte, and the target reads them as this suite does.
#[test]
fn the_committed_derived_sidecar_seeds_are_the_ones_written_here() {
    let written: BTreeMap<String, Vec<u8>> = seeds().into_iter().map(|s| (s.name.to_string(), s.bytes)).collect();
    let committed = committed();
    let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/derived_sidecar_decode and the seeds written here disagree on {differ:?}; rewrite them with \
         `cargo test -p engram-graph --test derived_sidecar_fuzz_seeds -- --ignored write_the_derived_sidecar_fuzz_seeds`"
    );
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets/derived_sidecar_decode.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    assert!(
        text.contains("realm: Realm(7),")
            && text.contains("namespace: Namespace(1),")
            && text.contains("kind: Kind::INDEX_ENTRY,")
            && text.contains("partition: Partition(0),")
            && text.contains("read_back(dir(), prefix(), stamp)")
            && text.contains("const FOOTER_LEN: usize = 8 + 8 + 8 + 8 + 32 + 4 + 4 + 4;")
            && text.contains("u64::from_le_bytes"),
        "{} no longer reads its input as the graph its seeds are written for",
        source.display()
    );
}

/// Every seed, put where the target puts its input, is read back at the
/// vintage its footer names, and every record in it decodes: the fuzzer
/// starts past the footer and the table of contents. At another vintage it
/// is refused whole.
#[test]
fn every_derived_sidecar_seed_reads_back_at_its_vintage() {
    let dir = TmpDir::new("read");
    for seed in seeds() {
        std::fs::write(sidecar_path(&dir.0, &prefix()), &seed.bytes).expect("the input's file");
        let records = read_back(&dir.0, &prefix(), vintage(&seed.bytes));
        assert!(records >= 3, "{}: {records} record(s) read back", seed.name);
        assert_eq!(read_back(&dir.0, &prefix(), vintage(&seed.bytes) ^ 1), 0, "{}: read at another vintage", seed.name);
        // Under another graph's prefix, the table of contents does not verify.
        let other = [0, 0, 0, 7, 0, 0, 0, 1];
        std::fs::write(sidecar_path(&dir.0, &other), &seed.bytes).expect("the input's file");
        assert_eq!(read_back(&dir.0, &other, vintage(&seed.bytes)), 0, "{}: read as another graph's", seed.name);
    }
}

/// Writes `fuzz/corpus/derived_sidecar_decode/*.seed` from the seeds above,
/// and removes any `.seed` there it no longer writes. Run it when they
/// change:
/// `cargo test -p engram-graph --test derived_sidecar_fuzz_seeds -- --ignored write_the_derived_sidecar_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_derived_sidecar_fuzz_seeds() {
    let seeds = seeds();
    std::fs::create_dir_all(corpus()).expect("the corpus directory");
    for stale in committed().into_keys().filter(|n| !seeds.iter().any(|s| s.name == n)) {
        std::fs::remove_file(corpus().join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for seed in &seeds {
        std::fs::write(corpus().join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
    }
}
