//! The seeds the `audit_record_decode` fuzz target starts from: records as
//! the trail writes them — a session opened from a source, logins that
//! succeeded and failed, a statement denied, a grant with its grantee, its
//! condition and its expiry, key events, a refusal counted with a loss
//! reported before it — and the pseudonym table beside them, its subjects
//! and its parties, committed as `fuzz/corpus/audit_record_decode/*.seed`
//! and each read back here as what it was written as (ledger L-839). And the
//! table as a start reads it from disk (ledger L-1824): a segment's frame, a
//! segment written whole in the place of two, a realm's parties' file, and
//! the record of the table's files.
//!
//! The target reads every input seven ways: as a record, as the subject
//! table written whole, as its parties, as a segment's frame, loaded and
//! read for the segments it takes the place of, as a realm's parties' file,
//! and as the record of the table's files. A seed of each starts the fuzzer
//! past the first byte that would refuse it. The pseudonyms are minted by a
//! table over a seeded generator, so the committed files are pinned byte for
//! byte.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_audit::{
    AuditEvent, AuditRecord, DdlTarget, Dropped, Held, Party, SchemaName, StatementDigest, SubjectRoll, Subjects,
    TableIndex,
};
use engram_crypto::DeterministicKeyRng;
use engram_key::{Namespace, Realm};

/// The segment the target loads its input as a frame of (its `SEGMENT`): a
/// frame written whole names segments below it that it takes the place of.
const SEGMENT: u32 = 7;

/// The realm whose parties' file the target reads its input as (its
/// `PARTY_REALM`).
const PARTY_REALM: Realm = Realm(1);

/// A seed: its file name without `.seed`, and its bytes.
struct Seed {
    name: &'static str,
    bytes: Vec<u8>,
}

/// What a seed is, read back.
enum Written {
    Record(AuditRecord),
    Subjects,
    Parties,
    /// A segment's frame: the segments it takes the place of, and the keys
    /// and subjects it holds, as the table writes them whole.
    Frame { replaced: Vec<u32>, holds: Vec<u8> },
    /// A realm's parties' file, holding this many.
    PartyFile(usize),
    /// The record of the table's files.
    Index(TableIndex),
}

/// A record of `event` in realm 1, at a fixed time, by `actor`.
fn record(event: AuditEvent, actor: Option<engram_audit::Pseudonym>) -> AuditRecord {
    AuditRecord {
        at_ms: 1_760_000_000_000,
        realm: Realm(1),
        actor,
        connection: Some(7),
        count: 1,
        dropped: None,
        event,
    }
}

/// Every seed, with what it was written as.
fn seeds() -> Vec<(Seed, Written)> {
    let rng = DeterministicKeyRng::from_seed(11);
    let mut table = Subjects::new();
    let alice = table.pseudonym(Realm(1), "local", "alice", &rng).expect("a subject's pseudonym");
    let bob = table.pseudonym(Realm(1), "https://issuer.example", "bob", &rng).expect("a subject's pseudonym");
    let source = table
        .source_pseudonym(Realm(1), "203.0.113.9", Held::BySession, &rng)
        .expect("a source's pseudonym");
    let claimed = table
        .claimed_pseudonym(Realm(1), "local", "mallory", "203.0.113.9", &rng)
        .expect("a claimed principal's pseudonym");
    let statement = StatementDigest([0x5A; 32]);
    let grant = DdlTarget::role("analyst", Some(Realm(1)))
        .privilege(Some("GRANT"), "READ", SchemaName("graph g".into()))
        .limited(Some("$attr.team = 'blue'".into()), Some(1_790_000_000_000))
        .grantee(Party::pseudonymous(bob));
    let mut counted = record(
        AuditEvent::rate_limited("statements", 41).naming(Some(Party::pseudonymous(source)), None),
        Some(alice),
    );
    counted.count = 41;
    counted.dropped = Some(Dropped { events: 3, since: 118 });
    let records = vec![
        (
            "a-session-opened-from-a-source",
            record(
                AuditEvent::session_opened_from(true, "socket").naming(Some(Party::pseudonymous(source)), None),
                None,
            ),
        ),
        ("a-login-that-succeeded", record(AuditEvent::auth_succeeded("local"), Some(alice))),
        (
            "a-login-that-failed-naming-whom-it-claimed",
            record(
                AuditEvent::auth_failed("basic", "bad credentials")
                    .naming(Some(Party::pseudonymous(source)), Some(Party::pseudonymous(claimed))),
                None,
            ),
        ),
        (
            "a-statement-denied",
            record(AuditEvent::denied("READ", SchemaName("graph g".into()), statement), Some(alice)),
        ),
        (
            "a-grant-with-its-grantee-condition-and-expiry",
            record(AuditEvent::ddl_on("GRANT", statement, grant), Some(alice)),
        ),
        ("a-realm-key-rotated", record(AuditEvent::key("rotated", Realm(1), 3), None)),
        (
            "a-namespace-key-destroyed",
            record(AuditEvent::namespace_key("destroyed", Realm(1), Namespace(2), 1), Some(alice)),
        ),
        (
            "a-column-key-created",
            record(AuditEvent::column_key("created", Realm(1), Namespace(1), "pii", 1), Some(alice)),
        ),
        ("a-refusal-counted-after-a-loss", counted),
    ];
    let mut out: Vec<(Seed, Written)> = records
        .into_iter()
        .map(|(name, r)| (Seed { name, bytes: r.encode() }, Written::Record(r)))
        .collect();
    out.push((
        Seed {
            name: "a-subject-table",
            bytes: table.encode(),
        },
        Written::Subjects,
    ));
    out.push((
        Seed {
            name: "a-party-table",
            bytes: table.encode_parties(),
        },
        Written::Parties,
    ));
    out.extend(on_disk());
    out
}

/// The seeds of the table as a start reads it from disk, from a table of its
/// own: subjects of two tenants and an administrator of the server's realm
/// counted against both (L-1615), written to segment 2, one more subject
/// written to segment 5, and the two written whole as one segment in their
/// place (L-1738); parties of two realms, each realm's in a file of its own
/// (L-1737); and the record of the files (L-1741).
fn on_disk() -> Vec<(Seed, Written)> {
    let rng = DeterministicKeyRng::from_seed(13);
    let roll = SubjectRoll::new(100);
    let mut table = Subjects::new().with_roll(Arc::clone(&roll));
    table.pseudonym(Realm(1), "local", "carol", &rng).expect("a subject's pseudonym");
    table.pseudonym(Realm(2), "https://issuer.example", "dave", &rng).expect("a subject's pseudonym");
    for tenant in [Realm(1), Realm(2)] {
        roll.admit(tenant, "local", "root").expect("room in the tenant");
    }
    roll.acting_outside([Realm(1), Realm(2)], "local", "root");
    table.pseudonym(Realm(0), "local", "root", &rng).expect("the administrator's pseudonym");
    let first = table.encode();
    let (frame, items) = table.unwritten_frame(usize::MAX).expect("a frame of what was minted");
    table.appended(2, items);
    table.pseudonym(Realm(1), "local", "erin", &rng).expect("a subject's pseudonym");
    let (_, more) = table.unwritten_frame(usize::MAX).expect("a frame of the one minted since");
    table.appended(5, more);
    let whole = table.merged_frame(&[2, 5], &[]).expect("segments 2 and 5 written whole");
    let both = table.encode();
    table.source_pseudonym(Realm(1), "203.0.113.7", Held::BySession, &rng).expect("a source's pseudonym");
    table
        .claimed_pseudonym(Realm(1), "local", "mallory", "203.0.113.7", &rng)
        .expect("a claimed principal's pseudonym");
    table.source_pseudonym(Realm(2), "198.51.100.4", Held::ByLogin, &rng).expect("a source's pseudonym");
    let index = TableIndex {
        live: [SEGMENT].into_iter().collect(),
        next: SEGMENT + 1,
        leaving: [2, 5].into_iter().collect(),
        party_gens: [(Realm(1), 2), (Realm(2), 1)].into_iter().collect(),
        moved: true,
    };
    vec![
        (
            Seed {
                name: "a-segments-frame",
                bytes: frame,
            },
            Written::Frame {
                replaced: Vec::new(),
                holds: first,
            },
        ),
        (
            Seed {
                name: "a-segment-written-whole-in-the-place-of-two",
                bytes: whole,
            },
            Written::Frame {
                replaced: vec![2, 5],
                holds: both,
            },
        ),
        (
            Seed {
                name: "a-realms-parties-file",
                bytes: table.encode_party_file(PARTY_REALM).expect("realm 1's parties"),
            },
            Written::PartyFile(2),
        ),
        (
            Seed {
                name: "a-record-of-the-tables-files",
                bytes: index.encode(),
            },
            Written::Index(index),
        ),
    ]
}

/// Where the target's seeds are committed.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/audit_record_decode")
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
/// and byte for byte, and the target reads what this suite reads them as.
#[test]
fn the_committed_audit_record_seeds_are_the_ones_written_here() {
    let written: BTreeMap<String, Vec<u8>> =
        seeds().into_iter().map(|(s, _)| (s.name.to_string(), s.bytes)).collect();
    let committed = committed();
    let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/audit_record_decode and the seeds written here disagree on {differ:?}; rewrite them with \
         `cargo test -p engram-audit --test fuzz_seeds -- --ignored write_the_audit_record_fuzz_seeds`"
    );
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets/audit_record_decode.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    for reads in [
        "AuditRecord::decode(data)",
        "Subjects::decode(data)",
        "restore_parties(data)",
        "load_frame(SEGMENT, data)",
        "Subjects::replaced_by(data)",
        "restore_party_file(PARTY_REALM, data)",
        "TableIndex::decode(data)",
    ] {
        assert!(text.contains(reads), "{} no longer reads its input with `{reads}`", source.display());
    }
    // The seeds are a frame of segment SEGMENT, and PARTY_REALM's file.
    for constant in [
        format!("const SEGMENT: u32 = {SEGMENT};"),
        format!("const PARTY_REALM: Realm = Realm({});", PARTY_REALM.0),
    ] {
        assert!(text.contains(&constant), "{} does not read the seeds as `{constant}` does", source.display());
    }
}

/// Every seed reaches the decoder it is for and reads back as what was
/// written: a record as the record, round-tripping; the subject table as a
/// table holding its subjects; the parties restored, and encoding to the
/// same bytes. A seed that is refused would leave the fuzzer starting from
/// the refusal.
#[test]
fn every_audit_record_seed_reads_back_as_what_was_written() {
    for (seed, written) in seeds() {
        match written {
            Written::Record(r) => {
                assert_eq!(AuditRecord::decode(&seed.bytes).as_ref(), Some(&r), "{}", seed.name);
                assert_eq!(r.encode(), seed.bytes, "{}", seed.name);
            }
            Written::Subjects => {
                let table = Subjects::decode(&seed.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", seed.name));
                assert_eq!(table.len(), 2, "{}: the two subjects", seed.name);
            }
            Written::Parties => {
                let mut t = Subjects::new();
                t.restore_parties(&seed.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", seed.name));
                assert_eq!(t.parties_held(), 2, "{}: the source and the claimed principal", seed.name);
                assert_eq!(t.encode_parties(), seed.bytes, "{}", seed.name);
            }
            Written::Frame { replaced, holds } => {
                let mut t = Subjects::new();
                assert_eq!(t.load_frame(SEGMENT, &seed.bytes), Ok(replaced.clone()), "{}", seed.name);
                assert_eq!(Subjects::replaced_by(&seed.bytes), Ok(replaced), "{}", seed.name);
                let holds = Subjects::decode(&holds).expect("the table written whole");
                assert!(t.holds_all_of(&holds) && holds.holds_all_of(&t), "{}: not what was written", seed.name);
                // The target's round trip: the segment written whole as one
                // of its own, read alone and read after it.
                let again = t.merged_frame(&[SEGMENT], &[]).expect("the segment written whole");
                let mut alone = Subjects::new();
                assert_eq!(alone.load_frame(SEGMENT + 1, &again), Ok(vec![SEGMENT]), "{}", seed.name);
                assert_eq!(t.load_frame(SEGMENT + 1, &again), Ok(vec![SEGMENT]), "{}", seed.name);
                assert!(t.holds_all_of(&alone) && alone.holds_all_of(&t), "{}: written whole, not the same", seed.name);
                assert!(t.holds_all_of(&holds) && holds.holds_all_of(&t), "{}: read again, not the same", seed.name);
            }
            Written::PartyFile(parties) => {
                let mut t = Subjects::new();
                t.restore_party_file(PARTY_REALM, &seed.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", seed.name));
                assert_eq!(t.parties_held(), parties, "{}: the realm's source and claimed principal", seed.name);
                assert_eq!(t.encode_party_file(PARTY_REALM), Some(seed.bytes), "{}", seed.name);
            }
            Written::Index(index) => {
                assert_eq!(TableIndex::decode(&seed.bytes).as_ref(), Some(&index), "{}", seed.name);
                assert_eq!(index.encode(), seed.bytes, "{}", seed.name);
            }
        }
    }
}

/// Writes `fuzz/corpus/audit_record_decode/*.seed` from the seeds above, and
/// removes any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-audit --test fuzz_seeds -- --ignored write_the_audit_record_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_audit_record_fuzz_seeds() {
    let seeds = seeds();
    std::fs::create_dir_all(corpus()).expect("the corpus directory");
    for stale in committed().into_keys().filter(|n| !seeds.iter().any(|(s, _)| s.name == n)) {
        std::fs::remove_file(corpus().join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for (seed, _) in &seeds {
        std::fs::write(corpus().join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
    }
}
