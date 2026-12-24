//! The seeds the `key_codecs` fuzz target starts from: keys and components
//! as the encoders write them — keys of each shape a body takes, a variable
//! component with its escapes, a prefix alone — committed as
//! `fuzz/corpus/key_codecs/*.seed`, and the target's rules
//! (`support/codecs.rs`) held over each of them and over their near misses.
//!
//! The encoders are pure, so the committed files are pinned byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[path = "support/codecs.rs"]
mod codecs;

use engram_key::{
    BlindTag, CellId, EntityId, KeyPrefix, Kind, Namespace, Partition, Realm, Structural, encode_key, encode_var_bytes,
};

/// A seed: its file name without `.seed`, and its bytes.
struct Seed {
    name: &'static str,
    bytes: Vec<u8>,
}

/// The prefix of `(realm, ns)`'s rows of `kind` in partition `part`.
fn prefix(realm: u32, ns: u32, kind: Kind, part: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(ns),
        kind,
        partition: Partition(part),
    }
}

/// The bytes `parts` encode to, one after another.
fn body(parts: &[&dyn Structural]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        p.encode_into(&mut out);
    }
    out
}

/// A variable component holding a literal zero, an escape's lookalike and a
/// trailing zero, followed by the next component.
fn escaped() -> Vec<u8> {
    let mut out = Vec::new();
    encode_var_bytes(&[0x00, 0x01, 0x00, 0x00, 0xFF, 0x00], &mut out);
    EntityId(7).encode_into(&mut out);
    out
}

/// Every seed.
fn seeds() -> Vec<Seed> {
    let mut var = Vec::new();
    encode_var_bytes(b"a label", &mut var);
    let mut prefix_alone = Vec::new();
    prefix(1, 1, Kind::NODE, 0).encode_into(&mut prefix_alone);
    vec![
        Seed {
            name: "a-node-key",
            bytes: encode_key(&prefix(1, 1, Kind::NODE, 0), &body(&[&EntityId(42)]), 7),
        },
        Seed {
            name: "an-edge-key-of-two-entities",
            bytes: encode_key(&prefix(2, 3, Kind::EDGE, 5), &body(&[&EntityId(1), &EntityId(u64::MAX)]), 1 << 40),
        },
        Seed {
            name: "a-key-with-a-cell-id",
            bytes: encode_key(&prefix(1, 1, Kind::INDEX_ENTRY, 0), &body(&[&CellId([0, 1, 2, 3, 4, 5, 6, 7])]), 9),
        },
        Seed {
            name: "a-key-with-a-blind-tag",
            bytes: encode_key(&prefix(1, 2, Kind::INDEX_ENTRY, 0), &body(&[&BlindTag([0xB1; 16])]), 11),
        },
        Seed {
            name: "a-key-whose-body-is-a-variable-component",
            bytes: encode_key(&prefix(1, 1, Kind::KV, 0), &escaped(), 13),
        },
        Seed {
            name: "a-key-at-the-first-commit-and-a-key-at-the-last",
            bytes: [
                encode_key(&prefix(0, 0, Kind::NODE, 0), &[], 0),
                encode_key(&prefix(u32::MAX, u32::MAX, Kind::from_byte(0xFF), u32::MAX), &[], u64::MAX),
            ]
            .concat(),
        },
        Seed {
            name: "a-variable-component-with-its-escapes",
            bytes: escaped(),
        },
        Seed {
            name: "a-variable-component",
            bytes: var,
        },
        Seed {
            name: "a-prefix-alone",
            bytes: prefix_alone,
        },
    ]
}

/// Where the target's seeds are committed.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/key_codecs")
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
/// and byte for byte, and the target runs the rules this suite holds them to.
#[test]
fn the_committed_key_codec_seeds_are_the_ones_written_here() {
    let written: BTreeMap<String, Vec<u8>> = seeds().into_iter().map(|s| (s.name.to_string(), s.bytes)).collect();
    let committed = committed();
    let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/key_codecs and the seeds written here disagree on {differ:?}; rewrite them with \
         `cargo test -p engram-key --test fuzz_seeds -- --ignored write_the_key_codec_fuzz_seeds`"
    );
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets/key_codecs.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    assert!(
        text.contains("crates/engram-key/tests/support/codecs.rs") && text.contains("codecs::key_codecs("),
        "{} does not run codecs::key_codecs, the rules its seeds are held to here",
        source.display()
    );
}

/// Every seed keeps the target's rules and reaches the decoders it is for: a
/// key splits, and so does each part of one read from its front; a variable
/// component decodes.
#[test]
fn every_key_codec_seed_round_trips() {
    for seed in seeds() {
        let got = codecs::key_codecs(&seed.bytes).unwrap_or_else(|why| panic!("{}: {why}", seed.name));
        let component = seed.name.starts_with("a-variable-component");
        assert_eq!(got.var_bytes, component, "{}", seed.name);
        if !component {
            assert!(got.prefix && got.commit_ts, "{}: {got:?}", seed.name);
            assert_eq!(got.key, seed.name != "a-prefix-alone", "{}: {got:?}", seed.name);
        }
    }
}

/// A key component read back is refused or read as what was written, never
/// on a guess. Near misses of a variable component — a zero followed by
/// neither an escape nor the terminator, a terminator cut in half, no
/// terminator at all, an escape at the very end — are each refused, and a
/// key or prefix too short to hold its fixed parts is refused; none breaks a
/// rule.
#[test]
fn a_crafted_key_is_refused_or_read_as_written() {
    let refused = |what: &str, bytes: &[u8]| {
        let got = codecs::key_codecs(bytes).unwrap_or_else(|why| panic!("{what}: {why}"));
        (got.var_bytes, got.prefix, got.key)
    };
    for (what, bytes) in [
        ("a zero then neither an escape nor the terminator", &[b'a', 0x00, 0x02, 0x00, 0x01][..]),
        ("a zero then another zero", &[0x00, 0x00, 0x01]),
        ("a terminator cut in half", &[b'a', b'b', 0x00]),
        ("no terminator", b"abc"),
        ("an escape and no terminator", &[0x00, 0xFF]),
        ("nothing", &[]),
    ] {
        assert!(!refused(what, bytes).0, "{what}: a variable component decoded");
    }
    let key = seeds().into_iter().find(|s| s.name == "a-node-key").expect("the seed").bytes;
    for cut in [0, 12, 13, 20] {
        let got = refused("a key cut short", &key[..cut]);
        assert!(!got.2, "a key of {cut} bytes split");
        assert_eq!(got.1, cut >= 13, "a prefix of {cut} bytes");
    }
}

/// Writes `fuzz/corpus/key_codecs/*.seed` from the seeds above, and removes
/// any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-key --test fuzz_seeds -- --ignored write_the_key_codec_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_key_codec_fuzz_seeds() {
    let seeds = seeds();
    std::fs::create_dir_all(corpus()).expect("the corpus directory");
    for stale in committed().into_keys().filter(|n| !seeds.iter().any(|s| s.name == n)) {
        std::fs::remove_file(corpus().join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for seed in &seeds {
        std::fs::write(corpus().join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
    }
}
