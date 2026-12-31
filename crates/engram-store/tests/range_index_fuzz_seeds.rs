//! The seeds the `range_index_decode` fuzz target starts from: range index
//! sidecars as `RangeIndex::to_bytes` writes them — over integers, negative
//! ones and ties among them, strings, floats at their edges, temporal values
//! of every class, a mix of every key class, and an index with nothing in it —
//! committed as `fuzz/corpus/range_index_decode/*.seed` (ledger L-839), and
//! each read back here as the target reads it. And each as versions 3 and 4 of
//! the file hold it, under its name and `-v3` or `-v4`: a store written by an
//! earlier build has those, and they are read by branches of their own.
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
    name: String,
    bytes: Vec<u8>,
}

/// The version of today's file, and the earlier ones the seeds are written as too.
const TODAY: u8 = b'5';
const EARLIER: [u8; 2] = [b'3', b'4'];

/// What `image`, a file of today's, is as the file of an earlier `version`,
/// which says nothing of a zone table: today's has a byte 0 there, or a 1 and
/// the version's text, empty in this suite.
fn as_version(image: &[u8], version: u8) -> Vec<u8> {
    let said = if image[24] == 0 { 1 } else { 9 };
    let mut out = [&b"ENGRIDX"[..], &[version], &image[8..24], &image[24 + said..image.len() - 32]].concat();
    let hash = blake3::hash(&out);
    out.extend_from_slice(hash.as_bytes());
    out
}

/// An entry's body: the node it points at, as the index stores one.
fn body(id: u64) -> Vec<u8> {
    id.to_be_bytes().to_vec()
}

/// The sidecar of an index over `entries` at vintage `ts`.
fn sidecar(ts: u64, entries: Vec<(IndexKey, Vec<u8>)>, unindexable: u64) -> Vec<u8> {
    RangeIndex::from_entries(def(), ts, entries, unindexable).to_bytes()
}

/// Every seed: today's, then the same as each earlier version's file.
fn seeds() -> Vec<Seed> {
    let mut out = Vec::new();
    for (name, bytes) in of_today() {
        assert_eq!(bytes[7], TODAY, "the version written");
        for version in EARLIER {
            out.push(Seed { name: format!("{name}-v{}", char::from(version)), bytes: as_version(&bytes, version) });
        }
        out.push(Seed { name: name.to_string(), bytes });
    }
    out
}

/// The seeds as today's file, each with its name.
fn of_today() -> Vec<(&'static str, Vec<u8>)> {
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
        ("integers-negative-ones-among-them", sidecar(100, ints, 0)),
        ("one-value-many-nodes", sidecar(101, ties, 0)),
        ("strings", sidecar(102, strings, 3)),
        ("floats-at-their-edges", sidecar(103, floats, 0)),
        ("every-temporal-class", sidecar(104, temporal, 0)),
        ("every-key-class", sidecar(105, mixed, 1)),
        ("an-index-with-nothing-in-it", sidecar(106, Vec::new(), 9)),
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
    let written: BTreeMap<String, Vec<u8>> = seeds().into_iter().map(|s| (s.name, s.bytes)).collect();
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
/// itself, or as today's where it is an earlier version's: the reader took
/// every entry it was given and nothing else. How many values were left out of
/// an index is not known from a file before version 4, whatever that says. And the
/// one seed with keys in a named zone is refused as an earlier version's, which
/// doesn't say by which zone table they were made.
#[test]
fn every_range_index_seed_reads_back_and_writes_back_as_itself() {
    let (mut read, mut refused) = (0, Vec::new());
    for (name, today) in of_today() {
        for version in [TODAY, EARLIER[0], EARLIER[1]] {
            let what = format!("{name}, version {}", char::from(version));
            let image = if version == TODAY { today.clone() } else { as_version(&today, version) };
            let Some(idx) = RangeIndex::from_bytes(&image, def()) else {
                refused.push(what);
                continue;
            };
            let said = u64::from_le_bytes(today[16..24].try_into().expect("8"));
            let left_out = if version == b'3' { engram_store::LEFT_OUT_NOT_KNOWN } else { said };
            assert_eq!(idx.unindexable(), left_out, "{what}");
            // Today's bytes with that count.
            let mut want = today[..today.len() - 32].to_vec();
            want[16..24].copy_from_slice(&left_out.to_le_bytes());
            let hash = blake3::hash(&want);
            want.extend_from_slice(hash.as_bytes());
            assert_eq!(idx.to_bytes(), want, "{what}");
            read += 1;
        }
    }
    assert_eq!(refused, ["every-temporal-class, version 3", "every-temporal-class, version 4"]);
    assert_eq!(read, 19);
}

/// Writes `fuzz/corpus/range_index_decode/*.seed` from the seeds above, and
/// removes any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-store --test range_index_fuzz_seeds -- --ignored write_the_range_index_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_range_index_fuzz_seeds() {
    let seeds = seeds();
    std::fs::create_dir_all(corpus()).expect("the corpus directory");
    for stale in committed().into_keys().filter(|n| !seeds.iter().any(|s| s.name == *n)) {
        std::fs::remove_file(corpus().join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for seed in &seeds {
        std::fs::write(corpus().join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
    }
}
