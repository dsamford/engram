//! The seeds the `keystore_decode` fuzz target starts from: keystore files as
//! `Keystore::create` and a root rotation write them, sealed under the unlock
//! key the target opens with — a new keystore, one whose root was rotated,
//! and one whose old root was retired — committed as
//! `fuzz/corpus/keystore_decode/*.seed` (ledger L-839), and each opened here
//! as the target opens it.
//!
//! A keystore is opened before anything else vouches for it, so its bytes may
//! be anything; from these the fuzzer mutates the header, the KDF record and
//! the sealed roots a boot reads. The roots and their nonces come from a
//! seeded generator, so the committed files are pinned byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::DeterministicKeyRng;
use engram_keystore::{CreateOptions, KdfParams, Keystore, UnlockKey, UnlockSource, decode_with_key};

/// The unlock key the target opens every input with
/// (`fuzz/fuzz_targets/keystore_decode.rs`).
const UNLOCK: [u8; 32] = [9; 32];

/// A seed: its file name without `.seed`, its bytes, and the root epochs it
/// opens to.
struct Seed {
    name: &'static str,
    bytes: Vec<u8>,
    roots: Vec<u32>,
}

/// A directory of its own, removed after the test.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-keystore-seeds-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("a directory");
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Unlock material written as an operator would: readable by its owner only.
fn write_owner_only(path: &Path, text: &str) {
    #[cfg(windows)]
    {
        use std::io::Write;
        let mut f = engram_keystore::create_owner_only(path).expect("create");
        f.write_all(text.as_bytes()).expect("write");
    }
    #[cfg(not(windows))]
    {
        std::fs::write(path, text).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
    }
}

/// Every seed, from one keystore read after each step.
fn seeds() -> Vec<Seed> {
    let dir = Dir::new("write");
    let unlock = dir.0.join("unlock.key");
    let hex: String = UNLOCK.iter().map(|b| format!("{b:02x}")).collect();
    write_owner_only(&unlock, &hex);
    let path = dir.0.join("keystore");
    let rng = DeterministicKeyRng::from_seed(3);
    let opts = CreateOptions {
        kdf: KdfParams::INSECURE_FOR_TESTS,
        split: (3, 5),
    };
    let (mut ks, _recovery) =
        Keystore::create(&path, &UnlockSource::File(unlock), None, &rng, opts).expect("a keystore");
    let read = || std::fs::read(&path).expect("the keystore file");
    let created = (read(), ks.root_epochs());
    let rotated_to = ks.rotate_root(&rng).expect("a root rotation");
    let rotated = (read(), ks.root_epochs());
    ks.retire_roots_below(rotated_to, &rng).expect("the old root retired");
    let retired = (read(), ks.root_epochs());
    drop(ks);
    [
        ("a-new-keystore", created),
        ("a-keystore-whose-root-was-rotated", rotated),
        ("a-keystore-whose-old-root-was-retired", retired),
    ]
    .into_iter()
    .map(|(name, (bytes, roots))| Seed { name, bytes, roots })
    .collect()
}

/// Where the target's seeds are committed.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/keystore_decode")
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
/// and byte for byte, and the target opens them as this suite does.
#[test]
fn the_committed_keystore_seeds_are_the_ones_written_here() {
    let written: BTreeMap<String, Vec<u8>> = seeds().into_iter().map(|s| (s.name.to_string(), s.bytes)).collect();
    let committed = committed();
    let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/keystore_decode and the seeds written here disagree on {differ:?}; rewrite them with \
         `cargo test -p engram-keystore --test keystore_fuzz_seeds -- --ignored write_the_keystore_fuzz_seeds`"
    );
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets/keystore_decode.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    assert!(
        text.contains("decode_with_key(data, &UnlockKey::new([9; 32]))"),
        "{} no longer opens its input under the unlock key its seeds are sealed under",
        source.display()
    );
}

/// Every seed opens under the target's unlock key to the roots it was written
/// with, so the fuzzer starts past the seal; under any other key it is
/// refused.
#[test]
fn every_keystore_seed_opens_to_its_roots() {
    for seed in seeds() {
        let roots = decode_with_key(&seed.bytes, &UnlockKey::new(UNLOCK)).unwrap_or_else(|e| panic!("{}: {e:?}", seed.name));
        assert_eq!(roots, seed.roots, "{}", seed.name);
        assert!(decode_with_key(&seed.bytes, &UnlockKey::new([8; 32])).is_err(), "{}: opened under another key", seed.name);
    }
}

/// Writes `fuzz/corpus/keystore_decode/*.seed` from the seeds above, and
/// removes any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-keystore --test keystore_fuzz_seeds -- --ignored write_the_keystore_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_keystore_fuzz_seeds() {
    let seeds = seeds();
    std::fs::create_dir_all(corpus()).expect("the corpus directory");
    for stale in committed().into_keys().filter(|n| !seeds.iter().any(|s| s.name == n)) {
        std::fs::remove_file(corpus().join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for seed in &seeds {
        std::fs::write(corpus().join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
    }
}
