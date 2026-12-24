//! The seeds the `catalogue_row_decode` fuzz target starts from: the rows a
//! column key's reseal (`ROTATE COLUMN KEY … RESEAL`, remediation plan
//! NEW-7) writes — begun, part-way with its cursor, part-way over two old
//! generations, and retired with its cursor — and the column key's row
//! written with its start, committed as
//! `fuzz/corpus/catalogue_row_decode/*.seed`, and the target's rules
//! (`support/catalogue.rs`) held over each of them.
//!
//! A boot resumes a reseal from its row, so the row is read before anything
//! else vouches for it; from these the fuzzer mutates the cursor, the phase
//! and the generations a boot acts on. The generations are minted by a key
//! ring from a seeded generator, as a server's `CREATE COLUMN KEY` and
//! rotation mint them, so the committed files are pinned byte for byte.
//!
//! Every other kind of row a boot reads back has a seed too (ledger L-839):
//! a role, a grant, a binding of a subject to a role, an organisation bound
//! to a realm, a revocation, a namespace with its owner, an encrypted
//! property, a pending request and a legal hold.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "support/catalogue.rs"]
mod catalogue;

use engram_authz::{Action, CatalogueRow, ColumnPhase, Effect, Grant, PendingRequest, RequestOp, ResealPhase, Resource};
use engram_crypto::{Custodian, DeterministicKeyRng, KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable};
use engram_key::{Kind, Namespace, Realm};

/// A seed: its file name without `.seed`, and its bytes.
struct Seed {
    name: &'static str,
    bytes: Vec<u8>,
}

/// The graph whose column key is resealed, and the key's name.
const REALM: Realm = Realm(1);
const NS: Namespace = Namespace(1);
const KEY: &str = "pii";

/// Three generations of one column key, as a key ring mints them: the
/// first, the one a rotation adds, and the one a second rotation adds.
fn generations() -> [u32; 3] {
    let rng = Arc::new(DeterministicKeyRng::from_seed(1));
    let ring = KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())) as Arc<dyn Custodian>,
        Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
        rng,
        KeyRingConfig::default(),
    );
    ring.provision(REALM, 1_000).expect("the realm's key");
    [1_000, 2_000, 3_000].map(|at| ring.create_column_key(REALM, at).expect("a column key's generation").epoch.0)
}

/// A reseal's row, as the server writes it with each batch it rewrites.
fn reseal(from: &[u32], to: u32, cursor: u64, state: ResealPhase) -> Vec<u8> {
    CatalogueRow::ColumnReseal {
        realm: REALM,
        ns: NS,
        name: KEY.into(),
        from: from.to_vec(),
        to,
        cursor,
        state,
    }
    .encode()
}

/// Every seed.
fn seeds() -> Vec<Seed> {
    let [first, second, third] = generations();
    let key = CatalogueRow::ColumnKey {
        realm: REALM,
        ns: NS,
        name: KEY.into(),
        generations: vec![first, second],
    }
    .encode();
    vec![
        Seed {
            name: "a-column-key-as-its-reseal-begins",
            bytes: key,
        },
        Seed {
            name: "a-reseal-begun",
            bytes: reseal(&[first], second, 0, ResealPhase::Resealing),
        },
        Seed {
            name: "a-reseal-part-way",
            bytes: reseal(&[first], second, 4_096, ResealPhase::Resealing),
        },
        Seed {
            name: "a-reseal-of-two-old-generations-part-way",
            bytes: reseal(&[first, second], third, 17, ResealPhase::Resealing),
        },
        Seed {
            name: "a-reseal-retired",
            bytes: reseal(&[first], second, 10_000, ResealPhase::Retired),
        },
    ]
}

/// The seeds of every other kind of row a boot reads back, each with the row
/// it was written as.
fn other_row_seeds() -> Vec<(Seed, CatalogueRow)> {
    let grant = Grant::new("reader", Effect::Allow, Action::Read, Resource::Namespace(REALM, NS)).expect("a grant");
    let rows = vec![
        ("a-tenants-role", CatalogueRow::Role { name: "reader".into(), realm: Some(REALM) }),
        ("a-servers-role", CatalogueRow::Role { name: "operator".into(), realm: None }),
        ("a-grant", CatalogueRow::Grant(grant)),
        (
            "a-subject-bound-to-a-role",
            CatalogueRow::Binding {
                issuer: "https://auth.example.com".into(),
                subject: "298765432109876543".into(),
                role: "reader".into(),
                realm: Some(REALM),
            },
        ),
        (
            "an-organisation-bound-to-a-realm",
            CatalogueRow::Org {
                issuer: "https://auth.example.com".into(),
                org: "111111111111111111".into(),
                realm: REALM,
            },
        ),
        (
            "a-revocation",
            CatalogueRow::Revocation {
                issuer: "local".into(),
                subject: "alice".into(),
                at_ms: 1_760_000_000_000,
            },
        ),
        ("a-namespace-and-its-owner", CatalogueRow::Namespace { ns: NS, owner: Some(REALM) }),
        (
            "an-encrypted-property",
            CatalogueRow::EncryptedProperty {
                realm: REALM,
                ns: NS,
                property: "ssn".into(),
                searchable: true,
                key: KEY.into(),
                audit_reads: true,
                state: ColumnPhase::Active,
            },
        ),
        (
            "a-pending-request",
            CatalogueRow::Request(PendingRequest {
                id: "req-1".into(),
                op: RequestOp::DestroyKeys(REALM),
                requester: ("local".into(), "alice".into()),
                created_ms: 1_760_000_000_000,
                expires_ms: 1_760_086_400_000,
            }),
        ),
        ("a-legal-hold", CatalogueRow::LegalHold { realm: REALM, since_ms: 1_760_000_000_000 }),
    ];
    rows.into_iter().map(|(name, row)| (Seed { name, bytes: row.encode() }, row)).collect()
}

/// Every seed committed for the target: the reseal's rows and every other
/// kind's.
fn every_seed() -> Vec<Seed> {
    let mut all = seeds();
    all.extend(other_row_seeds().into_iter().map(|(seed, _)| seed));
    all
}

/// Where the target's seeds are committed.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/catalogue_row_decode")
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
fn the_committed_catalogue_row_seeds_are_the_ones_written_here() {
    let written: BTreeMap<String, Vec<u8>> = every_seed().into_iter().map(|s| (s.name.to_string(), s.bytes)).collect();
    let committed = committed();
    let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/catalogue_row_decode and the seeds written here disagree on {differ:?}; rewrite them with \
         `cargo test -p engram-authz --test fuzz_seeds -- --ignored write_the_catalogue_row_fuzz_seeds`"
    );
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets/catalogue_row_decode.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    assert!(
        text.contains("crates/engram-authz/tests/support/catalogue.rs") && text.contains("catalogue::catalogue_row_decode("),
        "{} does not run catalogue::catalogue_row_decode, the rules its seeds are held to here",
        source.display()
    );
}

/// Every seed keeps the target's rules and decodes, under the KIND the
/// column rows share and no other, as the row it was written as: a reseal
/// in each phase, with its cursor. A seed that is refused would leave the
/// fuzzer starting from the refusal.
#[test]
fn every_reseal_seed_decodes_as_the_row_a_boot_resumes() {
    let [first, second, _] = generations();
    for seed in seeds() {
        let got = catalogue::catalogue_row_decode(&seed.bytes).unwrap_or_else(|why| panic!("{}: {why}", seed.name));
        assert_eq!(got.kinds, vec![Kind::ENCRYPTED_PROPERTY], "{}", seed.name);
    }
    let retired = seeds().into_iter().find(|s| s.name == "a-reseal-retired").expect("the seed");
    assert_eq!(
        CatalogueRow::decode(Kind::ENCRYPTED_PROPERTY, &retired.bytes),
        Ok(CatalogueRow::ColumnReseal {
            realm: REALM,
            ns: NS,
            name: KEY.into(),
            from: vec![first],
            to: second,
            cursor: 10_000,
            state: ResealPhase::Retired,
        })
    );
    assert!(engram_crypto::is_column_epoch(engram_crypto::KeyEpoch(first)), "a column key's generation: {first:#x}");
}

/// Every other kind of row's seed keeps the target's rules and decodes,
/// under its own KIND, as the row it was written as. A seed that is refused
/// would leave the fuzzer starting from the refusal.
#[test]
fn every_catalogue_row_seed_decodes_as_the_row_it_was_written_as() {
    for (seed, row) in other_row_seeds() {
        let got = catalogue::catalogue_row_decode(&seed.bytes).unwrap_or_else(|why| panic!("{}: {why}", seed.name));
        assert!(got.kinds.contains(&row.kind()), "{}: {got:?}", seed.name);
        assert_eq!(CatalogueRow::decode(row.kind(), &seed.bytes), Ok(row), "{}", seed.name);
    }
}

/// Writes `fuzz/corpus/catalogue_row_decode/*.seed` from the seeds above,
/// and removes any `.seed` there it no longer writes. Run it when they
/// change:
/// `cargo test -p engram-authz --test fuzz_seeds -- --ignored write_the_catalogue_row_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_catalogue_row_fuzz_seeds() {
    let seeds = every_seed();
    std::fs::create_dir_all(corpus()).expect("the corpus directory");
    for stale in committed().into_keys().filter(|n| !seeds.iter().any(|s| s.name == n)) {
        std::fs::remove_file(corpus().join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for seed in &seeds {
        std::fs::write(corpus().join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
    }
}
