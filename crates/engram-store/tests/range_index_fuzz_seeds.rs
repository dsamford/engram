//! The seeds the `range_index_decode` fuzz target starts from: range index
//! sidecars as `RangeIndex::to_bytes` writes them — over integers, negative
//! ones and ties among them, strings, floats at their edges, temporal values
//! of every class, a mix of every key class, and an index with nothing in it —
//! committed as `fuzz/corpus/range_index_decode/*.seed` (ledger L-839), and
//! each read back here as the target reads it.
//!
//! A sidecar is read back at open, before anything vouches for it; from these
//! the fuzzer mutates the counts, the key classes and the lengths the reader
//! must check against the bytes that exist. The encoding is pure, so the
//! committed files are pinned byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use engram_store::record::PropertyId;
use engram_store::{IndexDef, IndexKey, RangeIndex};

/// The index the target reads every input as (`fuzz/fuzz_targets/range_index_decode.rs`).
fn def() -> IndexDef {
    IndexDef::new(7, PropertyId(7))
}

/// A seed: its file name without `.seed`, and its bytes.
struct Seed {
    name: &'static str,
    bytes: Vec<u8>,
}

/// An entry's body: the node it points at, as the index stores one.
fn body(id: u64) -> Vec<u8> {
    id.to_be_bytes().to_vec()
}

/// The sidecar of an index over `entries` at vintage `ts`.
fn sidecar(ts: u64, entries: Vec<(IndexKey, Vec<u8>)>, unindexable: u64) -> Vec<u8> {
    RangeIndex::from_entries(def(), ts, entries, unindexable).to_bytes()
}

/// Every seed.
fn seeds() -> Vec<Seed> {
    let ints = (0..12i64).map(|i| (IndexKey::Int(if i % 2 == 0 { i } else { -i * 1_000 }), body(i as u64))).collect();
    let ties = (0..6u64).map(|i| (IndexKey::Int(42), body(i))).collect();
    let strings = ["", "a", "alice", "bob", "\u{e9}t\u{e9}", "zz"]
        .iter()
        .enumerate()
        .map(|(i, s)| (IndexKey::Str(s.as_bytes().to_vec()), body(i as u64)))
        .collect();
    let floats = [f64::NEG_INFINITY, -1.5, -0.0, 0.0, 2.25, f64::MAX, f64::INFINITY, f64::NAN]
        .iter()
        .enumerate()
        .map(|(i, f)| (IndexKey::Float(*f), body(i as u64)))
        .collect();
    let temporal = vec![
        (IndexKey::Date(-719_162), body(1)),
        (IndexKey::Date(20_000), body(2)),
        (IndexKey::Time(3_600_000_000_000, 0), body(3)),
        (IndexKey::Time(3_600_000_000_000, 7_200), body(7)),
        (IndexKey::LocalTime(86_399_999_999_999), body(4)),
        (IndexKey::datetime(1_760_000_000, 999_999_999, -3_600, None), body(8)),
        (IndexKey::DateTime(1_760_000_000, 999_999_999), body(5)),
        (IndexKey::datetime(1_760_000_000, 999_999_999, 0, Some("UTC")), body(9)),
        (IndexKey::datetime(1_760_000_000, 999_999_999, 3_600, Some("Europe/Paris")), body(10)),
        (IndexKey::LocalDateTime(-1, 0), body(6)),
    ];
    let mixed = vec![
        (IndexKey::Int(i64::MIN), body(1)),
        (IndexKey::Float(0.5), body(2)),
        (IndexKey::Str(b"k".to_vec()), body(3)),
        (IndexKey::Date(1), body(4)),
        (IndexKey::Time(1, 0), body(5)),
        (IndexKey::LocalTime(1), body(6)),
        (IndexKey::DateTime(1, 1), body(7)),
        (IndexKey::LocalDateTime(1, 1), body(8)),
    ];
    vec![
        Seed { name: "integers-negative-ones-among-them", bytes: sidecar(100, ints, 0) },
        Seed { name: "one-value-many-nodes", bytes: sidecar(101, ties, 0) },
        Seed { name: "strings", bytes: sidecar(102, strings, 3) },
        Seed { name: "floats-at-their-edges", bytes: sidecar(103, floats, 0) },
        Seed { name: "every-temporal-class", bytes: sidecar(104, temporal, 0) },
        Seed { name: "every-key-class", bytes: sidecar(105, mixed, 1) },
        Seed { name: "an-index-with-nothing-in-it", bytes: sidecar(106, Vec::new(), 9) },
    ]
}

/// Where the target's seeds are committed.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/range_index_decode")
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
fn the_committed_range_index_seeds_are_the_ones_written_here() {
    let written: BTreeMap<String, Vec<u8>> = seeds().into_iter().map(|s| (s.name.to_string(), s.bytes)).collect();
    let committed = committed();
    let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/range_index_decode and the seeds written here disagree on {differ:?}; rewrite them with \
         `cargo test -p engram-store --test range_index_fuzz_seeds -- --ignored write_the_range_index_fuzz_seeds`"
    );
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets/range_index_decode.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    assert!(
        text.contains("IndexDef::new(7, engram_store::record::PropertyId(7))") && text.contains("RangeIndex::from_bytes(data, def)"),
        "{} no longer reads its input as the index its seeds are written for",
        source.display()
    );
}

/// Every seed is read back by the decoder the target runs, and writes back as
/// itself: the reader took every entry it was given and nothing else.
#[test]
fn every_range_index_seed_reads_back_and_writes_back_as_itself() {
    for seed in seeds() {
        let idx = RangeIndex::from_bytes(&seed.bytes, def()).unwrap_or_else(|| panic!("{} was refused", seed.name));
        assert_eq!(idx.to_bytes(), seed.bytes, "{}", seed.name);
    }
}

/// Writes `fuzz/corpus/range_index_decode/*.seed` from the seeds above, and
/// removes any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-store --test range_index_fuzz_seeds -- --ignored write_the_range_index_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_range_index_fuzz_seeds() {
    let seeds = seeds();
    std::fs::create_dir_all(corpus()).expect("the corpus directory");
    for stale in committed().into_keys().filter(|n| !seeds.iter().any(|s| s.name == n)) {
        std::fs::remove_file(corpus().join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for seed in &seeds {
        std::fs::write(corpus().join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
    }
}
