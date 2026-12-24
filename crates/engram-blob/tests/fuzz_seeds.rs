//! The seeds the `blob_decode` fuzz target starts from: sealed blobs behind
//! the content keys that name them, and manifest entries as the manifest's
//! own writes leave them in a store, committed as
//! `fuzz/corpus/blob_decode/*.seed`, and the target's rules
//! (`support/decoders.rs`) held over each of them.
//!
//! A fuzzer cannot forge an AES-GCM tag, so from no seed it never finds a
//! blob that opens, and the rule that what opens is the blob its reference
//! names holds over nothing. From these it mutates blobs that do. A derived
//! key, a fixed stream and a fresh sealer per blob make sealing
//! deterministic, so the committed files are pinned byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[path = "support/decoders.rs"]
mod decoders;

use decoders::{BLOB, MANIFEST};
use engram_blob::{Tier, VerifyState, acquire_lease, add_ref, content_key, manifest_prefix, read_entry, seal_chunked};
use engram_crypto::{Sealer, Secret, StreamId};
use engram_key::{Namespace, Partition, Realm};
use engram_runtime::{Runtime, SimRuntime};
use engram_store::Store;

/// A seed: its file name without `.seed`, and its bytes.
struct Seed {
    name: &'static str,
    bytes: Vec<u8>,
}

/// `len` bytes of content.
fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// `data` sealed in chunks of `chunk_size` under the target's key, behind
/// its content key: what a reference names and an object tier hands back.
fn blob(data: &[u8], chunk_size: u32) -> Vec<u8> {
    let id = content_key(data);
    let mut sealer = Sealer::new(decoders::key(), StreamId(0));
    let sealed = seal_chunked(&mut sealer, &id, &Secret::new(data.to_vec()), chunk_size).expect("seal");
    [&[BLOB][..], &id, &sealed.encode()].concat()
}

/// The manifest rows the manifest's own operations write, read back raw
/// from the store: a first reference, a second deduplicated onto it with a
/// lease taken, and an entry of the object tier with its locator. And that
/// entry with every measured field set, as a scrub's answer sets them.
fn manifest_rows() -> Vec<(&'static str, Vec<u8>)> {
    let rt = SimRuntime::new(1);
    let out = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let rows = std::rc::Rc::clone(&out);
    rt.spawn(async move {
        let store = Store::new();
        let prefix = manifest_prefix(Realm(1), Namespace(1), Partition(1));
        let raw = |key: &[u8; 32]| store.get(&prefix, key).expect("the row");
        let engine = content_key(b"an image kept in the engine");
        add_ref(&store, &prefix, &engine, 27, Tier::T1Engine, None, b"a wrapped key".to_vec()).await.expect("a reference");
        rows.borrow_mut().push(("an-entry-of-one-reference", raw(&engine)));
        add_ref(&store, &prefix, &engine, 27, Tier::T1Engine, None, b"another wrapped key".to_vec())
            .await
            .expect("a second reference");
        acquire_lease(&store, &prefix, &engine, 5_000).await.expect("a lease");
        rows.borrow_mut().push(("an-entry-deduplicated-and-leased", raw(&engine)));
        let external = content_key(b"a film kept in the object tier");
        add_ref(&store, &prefix, &external, 1 << 30, Tier::T2External, Some([9; 32]), vec![7; 60])
            .await
            .expect("a reference");
        let mut e = read_entry(&store, &prefix, &external).expect("the entry");
        assert_eq!(e.verify, VerifyState::NotAttempted);
        rows.borrow_mut().push(("an-entry-in-the-object-tier", raw(&external)));
        // As a scrub records what it found.
        e.verify = VerifyState::Intact;
        e.verified_at = 6_000;
        e.verified_coverage = 100;
        rows.borrow_mut().push(("an-entry-a-scrub-verified", e.encode()));
    });
    rt.run(10_000_000).expect("completes");
    out.take()
}

/// Every seed.
fn seeds() -> Vec<Seed> {
    let mut out = vec![
        Seed {
            name: "an-empty-blob",
            bytes: blob(&[], 256),
        },
        Seed {
            name: "a-blob-of-one-chunk",
            bytes: blob(&content(100), 256),
        },
        Seed {
            name: "a-blob-of-four-chunks-the-last-short",
            bytes: blob(&content(1000), 256),
        },
        Seed {
            name: "a-blob-of-chunks-of-one-byte",
            bytes: blob(&content(5), 1),
        },
    ];
    for (name, row) in manifest_rows() {
        out.push(Seed {
            name,
            bytes: [&[MANIFEST][..], &row].concat(),
        });
    }
    out
}

/// Where the target's seeds are committed.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/blob_decode")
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
fn the_committed_blob_seeds_are_the_ones_written_here() {
    let written: BTreeMap<String, Vec<u8>> = seeds().into_iter().map(|s| (s.name.to_string(), s.bytes)).collect();
    let committed = committed();
    let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/blob_decode and the seeds written here disagree on {differ:?}; rewrite them with \
         `cargo test -p engram-blob --test fuzz_seeds -- --ignored write_the_blob_fuzz_seeds`"
    );
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets/blob_decode.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    assert!(
        text.contains("crates/engram-blob/tests/support/decoders.rs") && text.contains("decoders::blob_decode("),
        "{} does not run decoders::blob_decode, the rules its seeds are held to here",
        source.display()
    );
}

/// Every seed keeps the target's rules and reaches the decoder's answer: a
/// blob that opens whole, a manifest entry that decodes. A seed that is
/// refused would leave the fuzzer starting from the refusal.
#[test]
fn every_blob_seed_keeps_its_rules_and_opens() {
    for seed in seeds() {
        let got = decoders::blob_decode(&seed.bytes).unwrap_or_else(|why| panic!("{}: {why}", seed.name));
        let opens = seed.bytes[0] % 2 == BLOB;
        assert_eq!(
            got,
            decoders::Outcome {
                decoded: true,
                opened: opens
            },
            "{}",
            seed.name
        );
    }
}

/// What the rules hold a seed's mutations to. A blob behind another
/// reference's content key, a chunk of another blob of the same shape put
/// in one of its chunks' place, and a byte of a chunk changed: each still
/// decodes, opens nothing whole and breaks no rule.
#[test]
fn a_blob_opens_only_as_the_blob_its_reference_names() {
    let refused = |what: &str, input: &[u8]| {
        let got = decoders::blob_decode(input).unwrap_or_else(|why| panic!("{what}: {why}"));
        assert!(!got.opened, "{what} opened");
    };
    let one = blob(&content(1000), 256);
    let mut other_content = content(1000);
    other_content[0] ^= 1;
    let other = blob(&other_content, 256);
    // Behind another content key.
    refused("a blob behind another reference", &[&one[..33], &other[33..]].concat());
    // Chunk 1 of the other blob, in this one's place: the blobs are the same
    // shape, so the header and every offset agree.
    let chunk = 256 + engram_crypto::ENVELOPE_OVERHEAD;
    let at = 33 + 17 + chunk;
    let mut spliced = one.clone();
    spliced[at..at + chunk].copy_from_slice(&other[at..at + chunk]);
    refused("a chunk of another blob spliced in", &spliced);
    // A byte of a chunk changed.
    let mut flipped = one.clone();
    flipped[at + 20] ^= 0x40;
    refused("a chunk changed", &flipped);
}

/// Writes `fuzz/corpus/blob_decode/*.seed` from the seeds above, and removes
/// any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-blob --test fuzz_seeds -- --ignored write_the_blob_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_blob_fuzz_seeds() {
    let seeds = seeds();
    std::fs::create_dir_all(corpus()).expect("the corpus directory");
    for stale in committed().into_keys().filter(|n| !seeds.iter().any(|s| s.name == n)) {
        std::fs::remove_file(corpus().join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for seed in &seeds {
        std::fs::write(corpus().join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
    }
}
