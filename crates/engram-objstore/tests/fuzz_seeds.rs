//! The seeds the `beacon_decode` fuzz target starts from: beacons as an
//! advance of the root writes them to the object tier, read back from it
//! under their names, committed as `fuzz/corpus/beacon_decode/*.seed`, and
//! the target's rules (`support/beacon.rs`) held over each of them.
//!
//! A beacon ends in a hash of the rest, so from no seed a fuzzer rarely
//! makes one that decodes, and never reaches the check of its name. From
//! these it mutates beacons that do. The tier and the beacons are
//! deterministic, so the committed files are pinned byte for byte.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

#[path = "support/beacon.rs"]
mod beacon;

use engram_objstore::{MemoryTier, ObjectName, ObjectTier, RootBeacon, advance_root};
use engram_runtime::{Runtime, SimRuntime};

/// A seed: its file name without `.seed`, and its bytes.
struct Seed {
    name: &'static str,
    bytes: Vec<u8>,
}

/// Every seed: the first advance of a root, a later one naming another
/// manifest, and the last a sequence counts to.
fn seeds() -> Vec<Seed> {
    let advances = [
        ("the-first-advance", 1, [0x5a; 32]),
        ("a-later-advance", 1_000_003, *blake3::hash(b"a manifest segment").as_bytes()),
        ("the-last-advance-a-sequence-counts-to", u64::MAX, [0xff; 32]),
    ];
    let rt = SimRuntime::new(1);
    let out = Rc::new(RefCell::new(Vec::new()));
    let written = Rc::clone(&out);
    rt.spawn(async move {
        let tier = MemoryTier::new();
        for (name, seq, manifest) in advances {
            advance_root(&tier, RootBeacon { seq, manifest }).await.expect("an advance");
            let payload = tier.get(&ObjectName::Beacon { seq }).await.expect("the beacon");
            written.borrow_mut().push(Seed {
                name,
                bytes: [&seq.to_be_bytes()[..], &payload].concat(),
            });
        }
    });
    rt.run(10_000_000).expect("completes");
    out.take()
}

/// Where the target's seeds are committed.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/beacon_decode")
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
fn the_committed_beacon_seeds_are_the_ones_written_here() {
    let written: BTreeMap<String, Vec<u8>> = seeds().into_iter().map(|s| (s.name.to_string(), s.bytes)).collect();
    let committed = committed();
    let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/beacon_decode and the seeds written here disagree on {differ:?}; rewrite them with \
         `cargo test -p engram-objstore --test fuzz_seeds -- --ignored write_the_beacon_fuzz_seeds`"
    );
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets/beacon_decode.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    assert!(
        text.contains("crates/engram-objstore/tests/support/beacon.rs") && text.contains("beacon::beacon_decode("),
        "{} does not run beacon::beacon_decode, the rules its seeds are held to here",
        source.display()
    );
}

/// Every seed keeps the target's rules and decodes: a seed that is refused
/// would leave the fuzzer starting from the refusal. And each, under the
/// name of the next advance, is refused as corrupt and breaks no rule: the
/// rewind a stale payload under a newer name would be.
#[test]
fn every_beacon_seed_decodes_under_its_own_name_only() {
    for seed in seeds() {
        let got = beacon::beacon_decode(&seed.bytes).unwrap_or_else(|why| panic!("{}: {why}", seed.name));
        assert!(got.decoded, "{} was refused", seed.name);
        let named = u64::from_be_bytes(seed.bytes[..8].try_into().expect("8 bytes"));
        let renamed = [&named.wrapping_add(1).to_be_bytes()[..], &seed.bytes[8..]].concat();
        let got = beacon::beacon_decode(&renamed).unwrap_or_else(|why| panic!("{} renamed: {why}", seed.name));
        assert!(!got.decoded, "{} decoded under the next advance's name", seed.name);
    }
}

/// Writes `fuzz/corpus/beacon_decode/*.seed` from the seeds above, and
/// removes any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-objstore --test fuzz_seeds -- --ignored write_the_beacon_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_beacon_fuzz_seeds() {
    let seeds = seeds();
    std::fs::create_dir_all(corpus()).expect("the corpus directory");
    for stale in committed().into_keys().filter(|n| !seeds.iter().any(|s| s.name == n)) {
        std::fs::remove_file(corpus().join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for seed in &seeds {
        std::fs::write(corpus().join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
    }
}
