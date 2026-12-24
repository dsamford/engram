//! The seeds the `envelope_open`, `column_value_open` and `key_row_decode`
//! fuzz targets start from: envelopes and encrypted column values sealed
//! under the key each target opens with, and the rows a key ring's table
//! holds, committed as `fuzz/corpus/<target>/*.seed`.
//!
//! Each target's rule is that only an envelope naming its key's own
//! generation opens. A fuzzer cannot forge an AES-GCM tag, so from no seed
//! it never finds an envelope that opens, and the rule holds over nothing.
//! From these it mutates envelopes that do: one whose generation is
//! relabelled opens only if the header check in `engram_crypto::open` is
//! gone, and the target then fails.
//!
//! A derived key, a fixed stream and a fresh sealer per seed make sealing
//! deterministic, so the committed files are pinned byte for byte, as is the
//! key each target opens with.
//!
//! The key rows are a key ring's, from a seeded generator over a custodian
//! with constant roots, so they too are pinned byte for byte; the
//! `key_row_decode` target's rules are `support/key_row.rs`, held here over
//! each row and the near misses of a tombstone.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "support/key_row.rs"]
mod key_row;

use engram_crypto::column::{Mode, TAG_LEN, column_header, open_column, seal_column};
use engram_crypto::{
    Custodian, Dek, DeterministicKeyRng, KeyEpoch, KeyId, KeyRing, KeyRingConfig, KeyRow, KeyTable, LocalCustodian,
    MemoryKeyTable, Sealer, Secret, StreamId, derive_dek, envelope_key_epoch, open, open_bound,
};
use engram_key::{Namespace, Realm};

/// The key `envelope_open` opens under, as its source writes it.
const ENVELOPE_KEY: &str = "derive_dek(&[7; 32], Realm(1))";
/// The binding `envelope_open` opens a bound envelope with.
const ENVELOPE_BINDING: &[u8] = b"binding";
/// The key `column_value_open` opens under, as its source writes it.
const COLUMN_KEY: &str = "derive_dek(&[3; 32], Realm(7))";
/// The binding `column_value_open` opens a value with.
const COLUMN_BINDING: &[u8] = b"7/1/email";

fn envelope_key() -> Dek {
    derive_dek(&[7; 32], Realm(1))
}

fn column_key() -> Dek {
    derive_dek(&[3; 32], Realm(7))
}

/// A seed: the target it is for, its file name without `.seed`, its bytes.
struct Seed {
    target: &'static str,
    name: &'static str,
    bytes: Vec<u8>,
}

/// Every seed, each sealed by a sealer of its own on one stream.
fn seeds() -> Vec<Seed> {
    let sealer = |key: Dek| Sealer::new(key, StreamId(1));
    let value = || Secret::new(b"a value read back from disk".to_vec());
    let column = |mode| seal_column(&mut sealer(column_key()), mode, b"email", COLUMN_BINDING, b"alice@example.com");
    vec![
        Seed {
            target: "envelope_open",
            name: "an-envelope",
            bytes: sealer(envelope_key()).seal(&value()).into_vec(),
        },
        Seed {
            target: "envelope_open",
            name: "an-envelope-bound-to-its-place",
            bytes: sealer(envelope_key()).seal_bound(&value(), ENVELOPE_BINDING).into_vec(),
        },
        Seed {
            target: "envelope_open",
            name: "an-envelope-of-nothing",
            bytes: sealer(envelope_key()).seal(&Secret::new(Vec::new())).into_vec(),
        },
        Seed {
            target: "column_value_open",
            name: "a-randomized-value",
            bytes: column(Mode::Randomized),
        },
        Seed {
            target: "column_value_open",
            name: "a-searchable-value",
            bytes: column(Mode::Searchable),
        },
    ]
}

/// Where the fuzz lane is.
fn fuzz_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz")
}

/// The targets the seeds are for.
fn targets() -> BTreeSet<&'static str> {
    seeds().iter().map(|s| s.target).collect()
}

/// The `.seed` files committed for `target`, by name.
fn committed(target: &str) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(fuzz_dir().join("corpus").join(target)) else {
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

/// The seeds each target starts from are the ones written here, name for
/// name and byte for byte, and each target still opens under the key they
/// are sealed with. Otherwise the fuzzer would start from envelopes that do
/// not open, and the targets' rule would hold over nothing again.
#[test]
fn the_committed_envelope_seeds_are_the_ones_written_here() {
    for target in targets() {
        let written: BTreeMap<String, Vec<u8>> =
            seeds().into_iter().filter(|s| s.target == target).map(|s| (s.name.to_string(), s.bytes)).collect();
        let committed = committed(target);
        let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
        let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
        assert!(
            differ.is_empty(),
            "fuzz/corpus/{target} and the seeds written here disagree on {differ:?}; rewrite them with \
             `cargo test -p engram-crypto --test fuzz_seeds -- --ignored write_the_envelope_fuzz_seeds`"
        );
    }
    for (target, key, binding) in [("envelope_open", ENVELOPE_KEY, ENVELOPE_BINDING), ("column_value_open", COLUMN_KEY, COLUMN_BINDING)] {
        let path = fuzz_dir().join("fuzz_targets").join(format!("{target}.rs"));
        let source = std::fs::read_to_string(&path).expect("the target's source");
        let quoted = format!("b\"{}\"", String::from_utf8_lossy(binding));
        assert!(
            source.contains(key) && source.contains(&quoted),
            "{} no longer opens under {key} with {quoted}, the key and binding its seeds are sealed with",
            path.display()
        );
    }
}

/// Every seed opens under its target's key, and names that key's
/// generation; relabelled with another generation, it opens under none.
/// The second is the rule the targets hold mutated seeds to.
#[test]
fn every_envelope_seed_opens_and_a_relabelled_one_does_not() {
    let relabel = |bytes: &[u8], at: usize| {
        let mut out = bytes.to_vec();
        out[at..at + 4].copy_from_slice(&7u32.to_be_bytes());
        out
    };
    for seed in seeds() {
        let what = format!("{}/{}", seed.target, seed.name);
        match seed.target {
            "envelope_open" => {
                let key = envelope_key();
                let opens = |bytes: &[u8]| open(&key, bytes).is_ok() || open_bound(&key, bytes, ENVELOPE_BINDING).is_ok();
                assert!(opens(&seed.bytes), "{what} does not open");
                assert_eq!(envelope_key_epoch(&seed.bytes), Some(key.id().epoch), "{what}");
                // The generation is bytes 2..6 of the header.
                let relabelled = relabel(&seed.bytes, 2);
                assert_ne!(envelope_key_epoch(&relabelled), Some(key.id().epoch));
                assert!(!opens(&relabelled), "{what} opened under its key with another generation named");
            }
            "column_value_open" => {
                let key = column_key();
                let header = column_header(&seed.bytes).expect("a header");
                assert!(open_column(&key, &seed.bytes, COLUMN_BINDING).is_ok(), "{what} does not open");
                assert_eq!(header.epoch, key.id().epoch, "{what}");
                // Past the column's version, mode and blind tag, the envelope.
                let envelope = 2 + if header.tag.is_some() { TAG_LEN } else { 0 };
                let relabelled = relabel(&seed.bytes, envelope + 2);
                assert_ne!(column_header(&relabelled).map(|h| h.epoch), Some(key.id().epoch));
                assert!(
                    open_column(&key, &relabelled, COLUMN_BINDING).is_err(),
                    "{what} opened under its key with another generation named"
                );
            }
            other => panic!("a seed for an unknown target {other}"),
        }
    }
}

/// Writes `fuzz/corpus/<target>/*.seed` from the seeds above, and removes any
/// `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-crypto --test fuzz_seeds -- --ignored write_the_envelope_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_envelope_fuzz_seeds() {
    let seeds = seeds();
    for target in targets() {
        let dir = fuzz_dir().join("corpus").join(target);
        std::fs::create_dir_all(&dir).expect("the corpus directory");
        for stale in committed(target).into_keys().filter(|n| !seeds.iter().any(|s| s.target == target && s.name == n)) {
            std::fs::remove_file(dir.join(format!("{stale}.seed"))).expect("remove a seed no longer written");
        }
    }
    for seed in &seeds {
        let path = fuzz_dir().join("corpus").join(seed.target).join(format!("{}.seed", seed.name));
        std::fs::write(path, &seed.bytes).expect("write a seed");
    }
}

// ─── The key rows ───────────────────────────────────────────────────────────

/// Every key row seed, read from one key ring's table after each step, and
/// whether it is a tombstone: a realm's first key and the generation a
/// rotation made, a namespace's own key, a key rewrapped under a custodian's
/// second root, and the tombstone a destruction leaves.
fn key_row_seeds() -> Vec<(Seed, bool)> {
    let table = Arc::new(MemoryKeyTable::new());
    let ring = |roots: Vec<(u32, [u8; 32])>, seed: u64| {
        let rng = Arc::new(DeterministicKeyRng::from_seed(seed));
        KeyRing::new(
            Arc::new(LocalCustodian::new(roots, rng.clone())) as Arc<dyn Custodian>,
            Arc::clone(&table) as Arc<dyn KeyTable>,
            rng,
            KeyRingConfig::default(),
        )
    };
    let row = |id: KeyId| table.get(id).expect("the table answers").expect("the row").encode();
    let first = ring(vec![(1, [4; 32])], 1);
    let realm = first.provision(Realm(1), 1_000).expect("a realm's key");
    let a_realms_key = row(realm);
    let rotated = first.rotate(Realm(1), 2_000).expect("a rotation");
    let a_rotated_key = row(KeyId::new(Realm(1), rotated));
    first.namespace_key(Realm(1), Namespace(1), 2_500).expect("a namespace's key");
    let a_namespaces_key = row(KeyId::namespace(Realm(1), Namespace(1)));
    let other = first.provision(Realm(2), 3_000).expect("another realm's key");
    first.destroy_keys(Realm(1), &[KeyEpoch(1)], 4_000).expect("a key destroyed");
    let a_tombstone = row(realm);
    drop(first);
    // The custodian given a second root: a rewrap moves every live row to it.
    let second = ring(vec![(1, [4; 32]), (2, [5; 32])], 3);
    assert!(second.rewrap().expect("a rewrap") > 0);
    let a_rewrapped_key = row(other);
    let seed = |name, bytes| Seed {
        target: "key_row_decode",
        name,
        bytes,
    };
    vec![
        (seed("a-realms-key", a_realms_key), false),
        (seed("a-key-a-rotation-made", a_rotated_key), false),
        (seed("a-namespaces-key", a_namespaces_key), false),
        (seed("a-key-rewrapped-under-a-second-root", a_rewrapped_key), false),
        (seed("a-tombstone", a_tombstone), true),
    ]
}

/// The key row seeds the fuzzer starts from are the ones written here, name
/// for name and byte for byte, and the target runs the rules this suite
/// holds them to.
#[test]
fn the_committed_key_row_seeds_are_the_ones_written_here() {
    let written: BTreeMap<String, Vec<u8>> =
        key_row_seeds().into_iter().map(|(s, _)| (s.name.to_string(), s.bytes)).collect();
    let committed = committed("key_row_decode");
    let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/key_row_decode and the seeds written here disagree on {differ:?}; rewrite them with \
         `cargo test -p engram-crypto --test fuzz_seeds -- --ignored write_the_key_row_fuzz_seeds`"
    );
    let source = fuzz_dir().join("fuzz_targets").join("key_row_decode.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    assert!(
        text.contains("crates/engram-crypto/tests/support/key_row.rs") && text.contains("key_row::key_row_decode("),
        "{} does not run key_row::key_row_decode, the rules its seeds are held to here",
        source.display()
    );
}

/// A key row decodes as destroyed only from a tombstone (remediation plan
/// V3). Every seed keeps the target's rules and decodes as the row it is;
/// and none of the near misses of a tombstone — a byte more, a byte less,
/// the tombstone's tag with any other length, its bytes under another tag,
/// a live row cut short or run on, a tag no row has — decodes at all, as a
/// tombstone or as anything else.
#[test]
fn a_key_row_decodes_as_destroyed_only_from_a_tombstone() {
    let seeds = key_row_seeds();
    for (seed, tombstone) in &seeds {
        let got = key_row::key_row_decode(&seed.bytes).unwrap_or_else(|why| panic!("{}: {why}", seed.name));
        let expected = key_row::Outcome {
            live: !tombstone,
            destroyed: *tombstone,
        };
        assert_eq!(got, expected, "{}", seed.name);
    }
    let tombstone = &seeds.iter().find(|(_, t)| *t).expect("a tombstone").0.bytes;
    let live = &seeds.iter().find(|(s, _)| s.name == "a-realms-key").expect("a live row").0.bytes;
    assert_eq!(tombstone.len(), 9, "a tag and a timestamp");
    let mut misses: Vec<(String, Vec<u8>)> = vec![
        ("a tombstone and a byte".into(), [&tombstone[..], &[0]].concat()),
        ("a tombstone cut short".into(), tombstone[..8].to_vec()),
        ("a tombstone's bytes as a live row".into(), [&[1u8][..], &tombstone[1..]].concat()),
        ("a live row cut short".into(), live[..live.len() - 1].to_vec()),
        ("a live row and a byte".into(), [&live[..], &[0]].concat()),
        ("a live row under the tombstone's tag".into(), [&[2u8][..], &live[1..]].concat()),
        ("nothing".into(), Vec::new()),
    ];
    for len in (0..=17).filter(|&n| n != 8) {
        misses.push((format!("the tombstone's tag and {len} bytes"), [&[2u8][..], &vec![0xAB; len]].concat()));
    }
    for tag in [0u8, 3, 0x7F, 0xFF] {
        misses.push((format!("a tombstone under tag {tag}"), [&[tag][..], &tombstone[1..]].concat()));
    }
    for (what, bytes) in misses {
        assert_eq!(KeyRow::decode(&bytes), None, "{what}");
        assert_eq!(key_row::key_row_decode(&bytes), Ok(key_row::Outcome::default()), "{what}");
    }
}

/// Writes `fuzz/corpus/key_row_decode/*.seed` from the seeds above, and
/// removes any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-crypto --test fuzz_seeds -- --ignored write_the_key_row_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_key_row_fuzz_seeds() {
    let seeds: Vec<Seed> = key_row_seeds().into_iter().map(|(s, _)| s).collect();
    let dir = fuzz_dir().join("corpus").join("key_row_decode");
    std::fs::create_dir_all(&dir).expect("the corpus directory");
    for stale in committed("key_row_decode").into_keys().filter(|n| !seeds.iter().any(|s| s.name == n)) {
        std::fs::remove_file(dir.join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for seed in &seeds {
        std::fs::write(dir.join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
    }
}
