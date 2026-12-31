#![allow(clippy::disallowed_methods)]
//! The audit chain (security milestone §5.1), against a real key ring.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_audit::{
    Actor, AuditCipher, AuditError, AuditEvent, AuditLog, Beacon, BeaconCheck, BeaconStore, EventClass,
    FileBeacons, GROUP_LOGIN_PARTIES, GROUP_SESSION_SOURCES, Held, KeyRingCipher, LetGo, MemoryBeacons,
    PARTIES_HELD, PARTY_GROUPS, Party, Retention, SOURCE_ISSUER, SchemaName, StatementDigest, SubjectExport,
    Subjects, check_against, json_line, rfc3339, stored_bytes, syslog_frame, verify_file,
};
use engram_crypto::{
    DeterministicKeyRng, KeyEpoch, KeyId, KeyRing, KeyRingConfig, KeyRng, KeyTable,
    LocalCustodian, MemoryKeyTable,
};
use engram_key::Realm;
use engram_log::{ChainVerify, CommitLog};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);
impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-audit-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rng(seed: u64) -> Arc<dyn KeyRng> {
    Arc::new(DeterministicKeyRng::from_seed(seed))
}

fn ring(table: &Arc<MemoryKeyTable>) -> Arc<KeyRing> {
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng(1))),
        Arc::clone(table) as Arc<dyn KeyTable>,
        rng(2),
        KeyRingConfig::default(),
    ))
}

fn cipher(r: &Arc<KeyRing>) -> Arc<dyn AuditCipher> {
    Arc::new(KeyRingCipher::new(Arc::clone(r), 0).expect("the audit key"))
}

fn memory_log(c: Arc<dyn AuditCipher>) -> AuditLog {
    AuditLog::in_memory(c, rng(3), Retention::default(), Box::new(MemoryBeacons::default()), 4)
}

const T: Realm = Realm(7);

fn alice() -> Actor<'static> {
    Actor {
        realm: T,
        issuer: "https://idp.example",
        subject: "alice@corp.example",
    }
}

fn digest(b: u8) -> StatementDigest {
    StatementDigest([b; 32])
}

#[test]
fn a_record_round_trips_and_no_payload_reaches_the_chain_unsealed() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let mut log = memory_log(cipher(&r));
    let events = vec![
        AuditEvent::session_opened(true),
        AuditEvent::session_opened_from(false, "in-process"),
        AuditEvent::auth_failed("basic", "the credentials did not verify"),
        AuditEvent::denied("READ", SchemaName("Person.salary".into()), digest(9)),
        AuditEvent::config("/etc/engram/engram.toml".into(), "3f1c".into(), vec!["trace.marker".into()]),
        AuditEvent::config_built_from(
            "tls reload".into(),
            "9e2a".into(),
            vec![("client_ca".into(), "41d0".into()), ("crls".into(), "e3b0".into())],
        ),
        AuditEvent::key("rotate", T, 2),
        AuditEvent::Import(Box::new(engram_audit::ImportAccess {
            graph: SchemaName("7/3".into()),
            file: "people.csv".into(),
            openings: 5,
            bytes: 1,
            records: 2,
            left_out: 3,
            same_headers: 4,
            ended: "read to its end".into(),
            statement: digest(8),
        })),
    ];
    let mut seqs = Vec::new();
    for (i, e) in events.iter().enumerate() {
        seqs.push(log.record(1_000 + i as u64, T, Some(alice()), Some(42), e.clone()).expect("record"));
    }
    for (seq, e) in seqs.iter().zip(&events) {
        let back = log.read(*seq).expect("opens");
        assert_eq!(&back.event, e);
        assert_eq!(back.connection, Some(42));
        assert!(back.actor.is_some());
    }
    // Nothing identifying, and none of the record's text, is in the chain.
    for e in log.entries_from(0) {
        for needle in [&b"alice"[..], b"corp.example", b"salary", b"engram.toml", b"people.csv"] {
            assert!(
                !e.payload.windows(needle.len()).any(|w| w == needle),
                "seq {} carries {:?} in plaintext",
                e.seq,
                String::from_utf8_lossy(needle)
            );
        }
        assert_eq!(e.header.namespace, engram_audit::AUDIT_NS);
        assert!(EventClass::from_kind(e.header.kind).is_some());
    }
    assert_eq!(log.resolve(log.read(0).expect("r").actor.expect("a")), Some(("https://idp.example", "alice@corp.example")));
}

#[test]
fn verification_requires_no_key_when_every_payload_is_ciphertext() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let dir = Dir::new("verify");
    let other = Dir::new("verify-beacons");
    let wal = dir.0.join("audit.wal");
    let beacons = other.0.join("beacons");
    {
        let mut log = AuditLog::open(&wal, cipher(&r), rng(3), Retention::default(), Box::new(FileBeacons::new(&beacons)), 100)
            .expect("open");
        for i in 0..6 {
            log.record(i, T, Some(alice()), None, AuditEvent::privileged("TRACE")).expect("record");
        }
    }
    // A verifier holding NO key and no server: every hash checks.
    let (v, check) = verify_file(&wal, &MemoryBeacons::default()).expect("verify");
    assert!(matches!(v, ChainVerify::Intact { len: 6, .. }), "{v:?}");
    assert_eq!(check, BeaconCheck::NoBeacon);
    // Reopened over its beacons, the chain continues and every record still
    // opens.
    let log = AuditLog::open(&wal, cipher(&r), rng(3), Retention::default(), Box::new(FileBeacons::new(&beacons)), 100)
        .expect("reopen");
    assert_eq!(log.len(), 6);
    assert!(log.read(5).is_ok());
}

#[test]
fn a_payload_moved_to_another_entry_opens_under_nothing_and_a_tamper_breaks_the_chain() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    for i in 0..3 {
        log.record(i, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
    }
    let entries = log.entries_from(0).to_vec();
    let mut moved = entries[1].clone();
    moved.payload = entries[0].payload.clone();
    assert!(matches!(engram_audit::open_entry(c.as_ref(), &moved), Err(AuditError::Refused)));
    let mut tampered = entries.clone();
    tampered[1].payload[3] ^= 1;
    assert!(matches!(CommitLog::verify_entries(&tampered), ChainVerify::Broken { seq: 1 }));
}

#[test]
fn a_truncated_audit_chain_is_detected_by_its_beacon_and_never_by_the_chain_alone() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let dir = Dir::new("trunc");
    let other = Dir::new("trunc-beacons");
    let wal = dir.0.join("audit.wal");
    let beacons = other.0.join("beacons");
    {
        let mut log = AuditLog::open(&wal, cipher(&r), rng(3), Retention::default(), Box::new(FileBeacons::new(&beacons)), 1_000)
            .expect("open");
        for i in 0..10 {
            log.record(i, T, Some(alice()), None, AuditEvent::auth_failed("basic", "bad password")).expect("r");
        }
        log.beacon().expect("beacon");
        assert_eq!(log.check_beacon().expect("check"), BeaconCheck::Consistent);
    }
    // Someone cuts the chain file short.
    // At its LOGICAL end: the file is preallocated past it with zeroes.
    let len = engram_log::Wal::logical_len(&wal).expect("logical length");
    let f = std::fs::OpenOptions::new().write(true).open(&wal).expect("open");
    f.set_len(len - 40).expect("truncate");
    drop(f);
    let (v, check) = verify_file(&wal, &FileBeacons::new(&beacons)).expect("verify");
    assert!(
        matches!(v, ChainVerify::Intact { .. }),
        "the chain ALONE still verifies — a prefix of a valid chain is valid: {v:?}"
    );
    assert!(
        matches!(check, BeaconCheck::Truncated { attested: 10, found } if found < 10),
        "the beacon catches it: {check:?}"
    );
    // A beacon never rewinds.
    let mut b = FileBeacons::new(&beacons);
    assert!(matches!(
        b.publish(engram_audit::Beacon { len: 3, head: [0; 32], mac: None }),
        Err(AuditError::BeaconRewind { latest: 10, offered: 3 })
    ));
}

#[test]
fn a_rewritten_entry_is_caught_by_the_beacon_at_its_position() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let mut log = memory_log(cipher(&r));
    for i in 0..5 {
        log.record(i, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
    }
    let b = log.beacon().expect("beacon");
    // A forger rebuilds a chain of the same length with a different last entry.
    let mut forged = CommitLog::new();
    for e in &log.entries_from(0)[..4] {
        forged.append(e.header, e.payload.clone());
    }
    let last = &log.entries_from(0)[4];
    forged.append(last.header, vec![0; 40]);
    assert_eq!(check_against(&forged, b), BeaconCheck::Diverged { seq: 4 });
}

#[test]
fn an_erasure_request_pseudonymises_audit_records_and_the_chain_still_verifies() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let mut log = memory_log(cipher(&r));
    for i in 0..4 {
        log.record(i, T, Some(alice()), None, AuditEvent::auth_succeeded("oidc")).expect("r");
    }
    let before = log.read(0).expect("r").actor.expect("pseudonymous actor");
    assert!(log.resolve(before).is_some());
    let erased = log
        .erase_subject(T, "https://idp.example", "alice@corp.example", 10)
        .expect("erase");
    assert_eq!(erased, Some(before));
    assert_eq!(log.resolve(before), None, "the pseudonym no longer resolves");
    assert!(matches!(log.verify(), ChainVerify::Intact { .. }), "and the chain is whole");
    // Every old record is still there, still pseudonymous.
    assert_eq!(log.read(3).expect("r").actor, Some(before));
    // Later activity gets a FRESH pseudonym, unlinked to the erased one.
    let s = log.record(11, T, Some(alice()), None, AuditEvent::auth_succeeded("oidc")).expect("r");
    let after = log.read(s).expect("r").actor.expect("a");
    assert_ne!(after, before);
    // The erasure itself is recorded.
    assert!(log.entries_from(0).iter().any(|e| matches!(
        engram_audit::open_entry(cipher(&r).as_ref(), e).map(|r| r.event),
        Ok(AuditEvent::Erased { .. })
    )));
    // The table persists and restores, and no subject is in its bytes'
    // lookup keys — only in the entries erasure deletes.
    let bytes = log.subjects_bytes();
    let restored = Subjects::decode(&bytes).expect("decode");
    assert_eq!(restored.resolve(after), Some(("https://idp.example", "alice@corp.example")));
    assert_eq!(restored.resolve(before), None);
}

/// An erasure by statement (remediation plan M35) names a subject and no
/// realm, and the trail holds a subject under each realm it was
/// pseudonymised in: the realms it acted in, the one a refused attempt is
/// filed under, the one a role was bound to it in, and the claims failed
/// logins made in its name before and after a realm was known. Every one
/// stops resolving, each erasure is recorded under its pseudonym's realm, and
/// nobody else's entry goes. Erasing a subject the trail does not hold
/// changes nothing, and records nothing. A name longer than a claim keeps is
/// erased by that name whole, its claim with it.
#[test]
fn an_erasure_unlinks_its_subject_in_every_realm_and_every_claim_made_in_its_name() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    let (issuer, subject) = ("https://idp.example", "alice@corp.example");
    let acting = |realm| Actor { realm, issuer, subject };
    let bob = Actor {
        realm: T,
        issuer,
        subject: "bob@corp.example",
    };
    let claim = || AuditEvent::auth_failed("basic", "bad password").naming(Some(Party::source("192.0.2.7")), Some(Party::claimed(issuer, subject)));
    log.record(1, T, Some(acting(T)), None, AuditEvent::auth_succeeded("oidc")).expect("r");
    log.record(2, Realm(8), Some(acting(Realm(8))), None, AuditEvent::auth_succeeded("oidc")).expect("r");
    log.record(3, Realm(5), Some(acting(Realm(0))), None, AuditEvent::denied("READ", SchemaName("realm 5".into()), digest(1)))
        .expect("r");
    let bound = AuditEvent::ddl_on(
        "GRANT ROLE",
        digest(2),
        engram_audit::DdlTarget::role("readers", Some(Realm(9))).grantee(Party::subject(issuer, subject)),
    );
    log.record(4, Realm(9), Some(bob), None, bound).expect("r");
    log.record(5, Realm(0), None, None, claim()).expect("r");
    log.record(6, T, None, None, claim()).expect("r");
    log.record(7, T, Some(bob), None, AuditEvent::auth_succeeded("oidc")).expect("r");
    let records = log.len();

    let named = |log: &AuditLog| -> Vec<engram_audit::Pseudonym> {
        let mut out = Vec::new();
        for seq in 0..records {
            let rec = log.read(seq).expect("opens");
            if let (Some(a), true) = (rec.actor, seq != 3 && seq != 6) {
                out.push(a);
            }
            if let AuditEvent::Ddl { target: Some(t), .. } = &rec.event {
                out.extend(t.grantee.as_ref().and_then(Party::pseudonym));
            }
            out.extend(rec.event.claimed().and_then(Party::pseudonym));
        }
        out
    };
    let alices = named(&log);
    assert_eq!(alices.len(), 6, "alice is on the record six times over: {alices:?}");
    for p in &alices {
        assert_eq!(log.resolve(*p).map(|(_, s)| s), Some(subject));
    }
    let bobs = log.read(6).expect("opens").actor.expect("bob");
    let source = log.read(4).expect("opens").event.source().and_then(Party::pseudonym).expect("a source");

    let erased = log.erase_subject_everywhere(issuer, subject, 10).expect("erase");
    let unlinked: BTreeMap<engram_audit::Pseudonym, Realm> = erased.iter().map(|(r, p)| (*p, *r)).collect();
    for p in &alices {
        assert_eq!(log.resolve(*p), None, "a pseudonym of alice's resolves after her erasure");
        assert!(unlinked.contains_key(p), "{p:?} was unlinked and not said to be");
    }
    assert_eq!(unlinked.len(), 6, "alice holds six pseudonyms, two of them claims: {unlinked:?}");
    assert_eq!(
        log.resolve(bobs),
        Some((issuer, "bob@corp.example")),
        "an erasure took another subject's entry"
    );
    assert_eq!(log.resolve(source), Some((SOURCE_ISSUER, "192.0.2.7")), "an erasure took a source's entry");
    assert!(matches!(log.verify(), ChainVerify::Intact { .. }), "the chain is whole");
    // Each erasure is on the record, under its pseudonym's realm.
    let recorded: BTreeMap<engram_audit::Pseudonym, Realm> = (records..log.len())
        .filter_map(|seq| {
            let rec = log.read(seq).expect("opens");
            match rec.event {
                AuditEvent::Erased { pseudonym } => Some((pseudonym, rec.realm)),
                _ => None,
            }
        })
        .collect();
    assert_eq!(recorded, unlinked, "the erasures recorded are not the ones made, each under its realm");
    // Nothing is left to erase, and erasing it again records nothing.
    let (len, changes) = (log.len(), log.subjects_changes());
    assert_eq!(log.erase_subject_everywhere(issuer, subject, 11).expect("again"), Vec::new());
    assert_eq!(log.erase_subject_everywhere(issuer, "nobody@corp.example", 12).expect("nobody"), Vec::new());
    assert_eq!((log.len(), log.subjects_changes()), (len, changes), "an erasure of nothing changed something");
    // The table as written no longer names alice; a fresh logon is a fresh
    // pseudonym.
    let restored = Subjects::decode(&log.subjects_bytes()).expect("decode");
    for p in &alices {
        assert_eq!(restored.resolve(*p), None);
    }
    let s = log.record(13, T, Some(acting(T)), None, AuditEvent::auth_succeeded("oidc")).expect("r");
    let fresh = log.read(s).expect("opens").actor.expect("an actor");
    assert!(!alices.contains(&fresh), "alice's next logon carries an erased pseudonym");

    // A claim keeps only the first PARTY_BYTES bytes of the name it claimed,
    // and a subject's own pseudonym is under its name whole: the erasure of
    // a longer name, named whole, unlinks both.
    let long = format!("{}@corp.example", "l".repeat(engram_audit::PARTY_BYTES));
    let claimed_long =
        AuditEvent::auth_failed("basic", "bad password").naming(Some(Party::source("192.0.2.8")), Some(Party::claimed(issuer, &long)));
    let c = log.record(14, T, None, None, claimed_long).expect("r");
    let a = log
        .record(15, T, Some(Actor { realm: T, issuer, subject: &long }), None, AuditEvent::auth_succeeded("oidc"))
        .expect("r");
    let claim = log.read(c).expect("opens").event.claimed().and_then(Party::pseudonym).expect("a claim");
    let own = log.read(a).expect("opens").actor.expect("an actor");
    let erased = log.erase_subject_everywhere(issuer, &long, 16).expect("erase");
    assert_eq!(erased.len(), 2, "a long name's own pseudonym and its claim were not both unlinked: {erased:?}");
    assert_eq!(log.resolve(claim), None, "the claim of a name longer than a claim keeps resolves after its erasure");
    assert_eq!(log.resolve(own), None, "a long name's own pseudonym resolves after its erasure");
}

/// An erasure whose records reached the chain and whose subject table did
/// not — a crash between the two — is finished from its records once the
/// chain is opened again (the owner's decision of 2026-10-17): each
/// pseudonym they name that the table read back still resolves, the
/// subject's own and a claim made in its name, is unlinked, by the
/// pseudonym alone, and that is recorded once, under its realm, naming it.
/// The source the claim came from is no one the erasure named, and stays.
/// Finished again, nothing is left, and nothing is recorded.
#[test]
fn an_erasure_the_table_read_back_still_holds_is_finished_from_its_records() {
    let d = Dir::new("finish-erasure");
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let (wal, beacons) = (d.0.join("audit.wal"), d.0.join("audit.beacons"));
    let opened = || {
        AuditLog::open(&wal, cipher(&r), rng(3), Retention::default(), Box::new(FileBeacons::new(&beacons)), 100)
            .expect("the chain opens")
    };
    let (issuer, subject) = ("https://idp.example", "alice@corp.example");
    let (before, from, erased, source) = {
        let mut log = opened();
        log.record(1, T, Some(alice()), None, AuditEvent::auth_succeeded("oidc")).expect("alice acts");
        let claimed = AuditEvent::auth_failed("basic", "bad password")
            .naming(Some(Party::source("192.0.2.7")), Some(Party::claimed(issuer, subject)));
        let c = log.record(2, T, None, None, claimed).expect("a claim made in her name");
        let source = log.read(c).expect("opens").event.source().and_then(Party::pseudonym).expect("a source");
        // The table as the pass before the erasure wrote it.
        let mut before = Subjects::decode(&log.subjects_bytes()).expect("the subjects");
        before.restore_parties(&log.parties_bytes()).expect("the parties");
        let from = log.len();
        let erased = log.erase_subject_everywhere(issuer, subject, 3).expect("erase");
        // Durable as the pass that erased makes them: by its sync.
        log.sync().expect("the erasure's records are durable");
        (before, from, erased, source)
    };
    assert_eq!(erased.len(), 2, "the fixture: her own pseudonym and the claim are erased: {erased:?}");

    let mut log = opened().with_subjects(before);
    for (_, p) in &erased {
        assert!(log.resolve(*p).is_some(), "the fixture: the table read back no longer links {p:?}");
    }
    let len = log.len();
    let finished = log.finish_erasures(from, 4).expect("finish");
    assert_eq!(finished, erased, "the erasure was not finished, pseudonym for pseudonym, from its records");
    for (_, p) in &erased {
        assert_eq!(log.resolve(*p), None, "{p:?} still resolves once its erasure is finished");
    }
    assert_eq!(log.resolve(source), Some((SOURCE_ISSUER, "192.0.2.7")), "finishing the erasure took a source's entry");
    let recorded: Vec<(Realm, String)> = (len..log.len())
        .map(|seq| log.read(seq).expect("opens"))
        .filter_map(|rec| match rec.event {
            AuditEvent::Privileged { op, target: Some(t) } if op == engram_audit::ERASURE_FINISHED => Some((rec.realm, t.0)),
            _ => None,
        })
        .collect();
    assert_eq!(
        recorded,
        erased.iter().map(|(r, p)| (*r, p.to_hex())).collect::<Vec<_>>(),
        "the erasure's finishing is not on the record, once for each pseudonym, under its realm"
    );
    let len = log.len();
    assert_eq!(log.finish_erasures(from, 5).expect("again"), Vec::new(), "an erasure finished twice");
    assert_eq!(log.len(), len, "finishing nothing recorded something");
    // The table as written now links neither.
    let mut written = Subjects::decode(&log.subjects_bytes()).expect("the subjects");
    written.restore_parties(&log.parties_bytes()).expect("the parties");
    for (_, p) in &erased {
        assert_eq!(written.resolve(*p), None, "the table as written still links {p:?}");
    }
}

/// An erasure made while the beacons cannot be published records every
/// pseudonym it unlinks, and the sync after it, whose beacon fails, leaves
/// its records on the disk all the same, as [`AuditLog::durable_len`] says
/// (L-1736). Each record was synced as it was made, so the first one's
/// beacon failed the erasure part way: every pseudonym was unlinked, and
/// only the first was on the record, so the subject table, once written,
/// unlinked the rest with nothing on the record of why.
#[test]
fn an_erasure_made_while_the_beacons_are_out_records_every_pseudonym_it_unlinks() {
    let d = Dir::new("erasure-unattested");
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let (wal, beacons) = (d.0.join("audit.wal"), d.0.join("audit.beacons"));
    // Every sync publishes a beacon.
    let mut log =
        AuditLog::open(&wal, cipher(&r), rng(3), Retention::default(), Box::new(FileBeacons::new(&beacons)), 1)
            .expect("the chain opens");
    let (issuer, subject) = ("https://idp.example", "alice@corp.example");
    let a = log.record(1, T, Some(alice()), None, AuditEvent::auth_succeeded("oidc")).expect("alice acts");
    let claimed = AuditEvent::auth_failed("basic", "bad password").naming(None, Some(Party::claimed(issuer, subject)));
    let c = log.record(2, T, None, None, claimed).expect("a claim made in her name");
    let named = [
        log.read(a).expect("opens").actor.expect("her own pseudonym"),
        log.read(c).expect("opens").event.claimed().and_then(Party::pseudonym).expect("the claim's"),
    ];
    // The beacons cannot be published: a directory where their file is.
    std::fs::remove_file(&beacons).expect("take the beacons away");
    std::fs::create_dir(&beacons).expect("block the beacons");
    let from = log.len();
    let erased = log.erase_subject_everywhere(issuer, subject, 3);
    let synced = log.sync();
    let unlinked: Vec<_> = named.iter().copied().filter(|p| log.resolve(*p).is_none()).collect();
    let recorded: Vec<_> = (from..log.len())
        .filter_map(|seq| match log.read(seq).expect("opens").event {
            AuditEvent::Erased { pseudonym } => Some(pseudonym),
            _ => None,
        })
        .collect();
    assert_eq!(
        recorded, unlinked,
        "an erasure made while the beacons were out unlinked pseudonyms it did not record, or recorded ones it \
         did not unlink"
    );
    assert_eq!(erased.map(|e| e.len()).ok(), Some(2), "the erasure did not unlink both her pseudonyms");
    assert!(synced.is_err(), "the fixture: a sync whose beacon could not be published succeeded");
    assert_eq!(log.durable_len(), log.len(), "the sync whose beacon failed did not leave the erasure's records on the disk");
}

/// An erasure in one realm ([`AuditLog::erase_subject`], which the
/// simulation and the engine's tests use) records every pseudonym it
/// unlinks, and makes its records durable with one sync, whose failed beacon
/// leaves them on the disk all the same (L-1822). It unlinked every pseudonym
/// first and synced each record as it was made: the first record's beacon,
/// failing, stopped it part way, the subject's other pseudonyms unlinked with
/// nothing on the record of why, as the erasure of a subject everywhere did
/// before L-1736; and an erasure of three pseudonyms paid three syncs and
/// three beacons.
#[test]
fn an_erasure_in_one_realm_records_every_pseudonym_it_unlinks_and_syncs_them_once() {
    let d = Dir::new("erasure-one-realm");
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let (wal, beacons) = (d.0.join("audit.wal"), d.0.join("audit.beacons"));
    // Every sync publishes a beacon.
    let mut log =
        AuditLog::open(&wal, cipher(&r), rng(3), Retention::default(), Box::new(FileBeacons::new(&beacons)), 1)
            .expect("the chain opens");
    // A subject's own pseudonym in T, and the claims failed logins made in
    // its name there and before any realm was known: what its erasure in T
    // unlinks.
    let named = |log: &mut AuditLog, subject: &str, at: u64| -> Vec<engram_audit::Pseudonym> {
        let actor = Actor { realm: T, issuer: "local", subject };
        let a = log.record(at, T, Some(actor), None, AuditEvent::auth_succeeded("basic")).expect("it acts");
        let mut out = vec![log.read(a).expect("opens").actor.expect("its own pseudonym")];
        for realm in [T, Realm(0)] {
            let claim = AuditEvent::auth_failed("basic", "bad password").naming(None, Some(Party::claimed("local", subject)));
            let c = log.record(at, realm, None, None, claim).expect("a claim made in its name");
            out.push(log.read(c).expect("opens").event.claimed().and_then(Party::pseudonym).expect("the claim's"));
        }
        out
    };
    let bobs = named(&mut log, "bob", 1);
    let alices = named(&mut log, "alice", 2);
    // Bob's erasure, the beacons taking it.
    let published = log.beacons_published();
    let bob = log.erase_subject(T, "local", "bob", 3);
    let beacons_for_bob = log.beacons_published() - published;
    // Then the beacons cannot be published: a directory where their file is.
    std::fs::remove_file(&beacons).expect("take the beacons away");
    std::fs::create_dir(&beacons).expect("block the beacons");
    let from = log.len();
    let alice = log.erase_subject(T, "local", "alice", 4);
    let unlinked: Vec<_> = alices.iter().copied().filter(|p| log.resolve(*p).is_none()).collect();
    let recorded: Vec<_> = (from..log.len())
        .filter_map(|seq| match log.read(seq).expect("opens").event {
            AuditEvent::Erased { pseudonym } => Some(pseudonym),
            _ => None,
        })
        .collect();
    assert_eq!(bob, Ok(Some(bobs[0])), "bob's erasure did not answer his own pseudonym");
    assert!(bobs.iter().all(|p| log.resolve(*p).is_none()), "bob's erasure left a pseudonym of his linked");
    assert_eq!(
        recorded, unlinked,
        "an erasure in one realm made while the beacons were out unlinked pseudonyms it did not record, or recorded \
         ones it did not unlink"
    );
    assert_eq!(
        beacons_for_bob, 1,
        "an erasure of three pseudonyms in one realm published {beacons_for_bob} beacons, a sync each, where one sync \
         makes its records durable"
    );
    assert_eq!(unlinked.len(), 3, "the erasure did not unlink all three of her pseudonyms");
    assert!(alice.is_err(), "the fixture: a sync whose beacon could not be published succeeded");
    assert_eq!(log.durable_len(), log.len(), "the sync whose beacon failed did not leave the erasure's records on the disk");
}

/// The record that an approved erasure was made for its request is found
/// again once the chain is opened afresh — how an approval after a restart
/// learns the erasure ran (L-1706) — and only that request's, filed under the
/// system realm, made at or after the time asked: a record of another
/// request, one filed under a tenant's realm, or one made before is not it.
#[test]
fn the_record_that_an_erasure_was_made_for_a_request_is_found_after_a_restart() {
    let d = Dir::new("erasure-made-for");
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let (wal, beacons) = (d.0.join("audit.wal"), d.0.join("audit.beacons"));
    let opened = || {
        AuditLog::open(&wal, cipher(&r), rng(3), Retention::default(), Box::new(FileBeacons::new(&beacons)), 100)
            .expect("the chain opens")
    };
    let made = |id: &str| AuditEvent::privileged_on(engram_audit::ERASURE_MADE_FOR, SchemaName(id.into()));
    {
        let mut log = opened();
        log.append(5, T, None, None, made("r-tenants")).expect("one filed under a tenant's realm");
        log.append(10, Realm(0), None, None, made("r-000000000001")).expect("the erasure's");
        log.sync().expect("durable");
    }
    let log = opened();
    let found = |id: &str, since: u64| log.privileged_recorded(engram_audit::ERASURE_MADE_FOR, id, since).expect("read");
    assert!(found("r-000000000001", 10), "the erasure's record was not found after the chain was opened afresh");
    assert!(!found("r-000000000002", 0), "another request's erasure was taken for this one's");
    assert!(!found("r-000000000001", 11), "a record made before the time asked was taken for one made since");
    assert!(!found("r-tenants", 0), "a record filed under a tenant's realm was taken for the server's");
}

/// Retention is a minimum (remediation plan L11): rotation drops only a
/// prefix of the chain whose every record has expired, so a record of a
/// class kept longer keeps itself and every record after it, the expired
/// ones too, until it expires in its turn.
#[test]
fn a_segment_holding_one_unexpired_record_is_kept() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let mut per_class = BTreeMap::new();
    per_class.insert(EventClass::Session, 1_000);
    per_class.insert(EventClass::Key, 100_000);
    let mut log = AuditLog::in_memory(
        cipher(&r),
        rng(5),
        Retention {
            default_ms: 1_000,
            per_class,
        },
        Box::new(MemoryBeacons::default()),
        1_000,
    );
    for i in 0..2 {
        log.record(i, T, None, None, AuditEvent::session_opened(false)).expect("r");
    }
    let key = log.record(2, T, None, None, AuditEvent::key("rotate", T, 2)).expect("r");
    let after: Vec<u64> = (3..6)
        .map(|i| log.record(i, T, None, None, AuditEvent::session_opened(false)).expect("r"))
        .collect();

    // Every session is past its second; the key's record is within its
    // hundred: the two sessions before it go, and the three after it stay.
    assert_eq!(log.rotate(10_000).expect("rotate"), 2);
    assert_eq!(log.first_retained(), key, "rotation went past a record that has not expired");
    for seq in std::iter::once(key).chain(after.iter().copied()) {
        assert!(log.read(seq).is_ok(), "record {seq} went with the expired prefix, though it follows a kept one");
    }
    // Once the key's record expires, the segment it held goes with it.
    assert!(log.rotate(200_000).expect("rotate") >= 4);
    assert!(log.first_retained() > *after.last().expect("a record"));
}

#[test]
fn retention_rotates_the_expired_prefix_and_a_legal_hold_stops_it_for_its_realm() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let mut per_class = BTreeMap::new();
    per_class.insert(EventClass::Session, 1_000);
    let mut log = AuditLog::in_memory(
        cipher(&r),
        rng(3),
        Retention {
            default_ms: 10_000,
            per_class,
        },
        Box::new(MemoryBeacons::default()),
        1_000,
    );
    // Old sessions, then an auth failure in realm 9, then recent sessions.
    for i in 0..3 {
        log.record(i, T, None, None, AuditEvent::session_opened(false)).expect("r");
    }
    log.record(100, Realm(9), None, None, AuditEvent::auth_failed("basic", "x")).expect("r");
    log.record(5_000, T, None, None, AuditEvent::session_opened(false)).expect("r");

    // At 2_000 the three old sessions are past their 1 s; the auth failure is
    // within its 10 s default, so the prefix stops there.
    assert_eq!(log.rotate(2_000).expect("rotate"), 3);
    assert_eq!(log.first_retained(), 3);
    assert_eq!(log.check_beacon().expect("c"), BeaconCheck::Consistent, "a beacon went first");
    assert!(matches!(log.verify(), ChainVerify::Intact { .. }));
    assert!(matches!(log.read(0), Err(AuditError::NotRetained(0))));
    let last = log.len() - 1;
    assert!(matches!(log.read(last).expect("r").event, AuditEvent::Rotated { below: 3 }), "recorded");

    // A hold on realm 9 keeps its failure — and everything after it — past
    // its retention.
    log.legal_hold(Realm(9), true, 20_000).expect("hold");
    assert_eq!(log.rotate(50_000).expect("rotate"), 0, "held");
    log.legal_hold(Realm(9), false, 50_001).expect("lift");
    assert!(log.rotate(1_000_000).expect("rotate") > 0, "lifted");
}

/// A hold restored at a start, as the server's catalogue keeps it
/// (remediation plan M35), stops rotation at its realm from the first
/// rotation on, and is not recorded again: it was recorded when it was
/// placed. Lifted, the next rotation drops what it kept.
#[test]
fn a_hold_restored_at_a_start_stops_rotation_and_is_not_recorded_again() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let mut log = AuditLog::in_memory(
        cipher(&r),
        rng(4),
        Retention {
            default_ms: 1_000,
            per_class: BTreeMap::new(),
        },
        Box::new(MemoryBeacons::default()),
        1_000,
    )
    .with_holds([Realm(9)]);
    assert!(log.held(Realm(9)) && !log.held(T));
    assert!(log.is_empty(), "restoring a hold recorded it again");
    log.record(1, T, None, None, AuditEvent::session_opened(false)).expect("r");
    log.record(2, Realm(9), None, None, AuditEvent::auth_failed("basic", "x")).expect("r");
    log.record(3, T, None, None, AuditEvent::session_opened(false)).expect("r");
    assert_eq!(log.rotate(100_000).expect("rotate"), 1, "rotation stops at the held realm's record");
    assert_eq!(log.first_retained(), 1);
    log.legal_hold(Realm(9), false, 100_001).expect("lift");
    assert!(!log.held(Realm(9)));
    assert!(log.rotate(200_000).expect("rotate") > 0, "lifted");
    assert!(log.first_retained() > 2, "the held realm's record went with the lift");
}

/// A hold's answer is its own record's sequence number (remediation plan
/// M35), not the chain's last: the sync that makes the hold durable records
/// first what the subject table let go for room, after the hold's record.
#[test]
fn a_legal_hold_answers_the_sequence_number_of_its_own_record() {
    let table = Arc::new(MemoryKeyTable::new());
    let mut log = memory_log(cipher(&ring(&table)));
    for i in 0..PARTIES_HELD as u64 + 1_000 {
        let address = format!("2001:db8::{:x}:{:x}", i >> 16, i & 0xffff);
        let opened = AuditEvent::session_opened_from(false, "socket").naming(Some(Party::source(&address)), None);
        log.append(1_000, Realm(0), None, Some(1 + i), opened).expect("opened");
    }
    let answered = log.legal_hold(Realm(9), true, 2_000).expect("hold");
    let event = log.read(answered).expect("opens").event;
    assert!(
        matches!(event, AuditEvent::LegalHold { realm: Realm(9), on: true }),
        "the hold answered a sequence number that is not its record's: {event:?}"
    );
    let last = log.read(log.len() - 1).expect("opens").event;
    assert!(
        answered < log.len() - 1 && matches!(last, AuditEvent::PartiesLetGo { .. }),
        "the control: the sync recorded what the flood let go after the hold: {last:?}"
    );
}

#[test]
fn a_tenant_shred_leaves_its_audit_trail_intact_and_verifiable() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let mut log = memory_log(cipher(&r));
    r.provision(T, 0).expect("tenant key");
    for i in 0..3 {
        log.record(i, T, Some(alice()), None, AuditEvent::denied("READ", SchemaName("Person".into()), digest(1))).expect("r");
    }
    r.destroy(KeyId::new(T, KeyEpoch(1)), 10).expect("shred the tenant");
    for s in 0..3 {
        assert!(log.read(s).is_ok(), "the audit key is not the tenant's");
    }
    assert!(matches!(log.verify(), ChainVerify::Intact { .. }));
}

/// The audit key rotates as every key does, and the trail follows it
/// (remediation plan L15): a record sealed after a rotation is sealed under
/// the new generation, not under the sealer the trail took before it, and a
/// record sealed before it still opens. A change of some other realm's keys
/// moves the trail to no new generation of its own, and takes it no new
/// sealer, so it costs no nonce stream.
#[test]
fn audit_records_after_a_rotation_are_sealed_under_the_new_epoch() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let mut log = memory_log(cipher(&r));
    let epoch_of = |log: &AuditLog, seq: u64| {
        engram_crypto::envelope_key_epoch(&log.entries_from(seq)[0].payload).expect("a sealed payload")
    };
    let before = log.record(1_000, T, Some(alice()), None, AuditEvent::session_opened(true)).expect("record");
    let first = r.current_epoch(engram_audit::AUDIT_KEY_REALM).expect("the audit key");
    assert_eq!(epoch_of(&log, before), first);

    // Another realm's key is made: the trail keeps its generation, and its
    // sealer. The generation alone would not say so — a new sealer at the
    // same generation seals under it too — but a new sealer is a new nonce
    // stream, reserved durably in the key table: the stream id is the
    // nonce's first four bytes, after version, algorithm and generation.
    let stream_of = |log: &AuditLog, seq: u64| -> [u8; 4] {
        log.entries_from(seq)[0].payload[6..10].try_into().expect("a sealed payload")
    };
    r.provision(T, 1_500).expect("a tenant key");
    let beside = log.record(1_600, T, Some(alice()), None, AuditEvent::session_opened(true)).expect("record");
    assert_eq!(epoch_of(&log, beside), first, "another realm's key moved the trail's");
    assert_eq!(
        stream_of(&log, beside),
        stream_of(&log, before),
        "another realm's key change took the trail a new sealer, and a new nonce stream"
    );

    let next = r.rotate(engram_audit::AUDIT_KEY_REALM, 2_000).expect("rotate the audit key");
    assert_ne!(next, first);
    let after = log.record(3_000, T, Some(alice()), None, AuditEvent::session_opened(true)).expect("record");
    assert_eq!(
        epoch_of(&log, after),
        next,
        "a record after the audit key rotated was sealed under its old generation"
    );
    for seq in [before, beside, after] {
        assert!(log.read(seq).is_ok(), "record {seq} opens across the rotation");
    }
    assert!(matches!(log.verify(), ChainVerify::Intact { .. }));
}

#[test]
fn an_unavailable_audit_key_refuses_rather_than_writing_plaintext() {
    let table = Arc::new(MemoryKeyTable::new());
    table.set_offline(true);
    let r = ring(&table);
    assert!(
        KeyRingCipher::new(r, 0).is_err(),
        "no audit key, no audit log — never a plaintext one"
    );
}

#[test]
fn a_crash_between_sealing_and_appending_leaves_the_chain_as_it_was() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let mut log = memory_log(cipher(&r));
    log.record(0, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
    let crashed = engram_observe::with_crash_at("audit.between_sealing_and_appending", || {
        let _ = log.record(1, T, None, None, AuditEvent::privileged("TRACE"));
    });
    assert!(crashed.is_err());
    assert_eq!(log.len(), 1);
    assert!(matches!(log.verify(), ChainVerify::Intact { len: 1, .. }));
    assert_eq!(log.record(2, T, None, None, AuditEvent::privileged("TRACE")).expect("r"), 1);
}

/// A session's opening record names where the connection came from — the
/// kind of origin, never its address (the library session's finding #10) —
/// and one that names none is written exactly as earlier builds wrote it, so
/// a chain they wrote reads the same.
#[test]
fn a_session_record_names_its_origin_and_one_naming_none_is_written_as_before() {
    let record = |event| engram_audit::AuditRecord {
        at_ms: 1,
        realm: T,
        actor: None,
        connection: Some(7),
        count: 1,
        dropped: None,
        event,
    };
    let before = record(AuditEvent::session_opened(true));
    let bytes = before.encode();
    assert_eq!(
        bytes[bytes.len() - 2..],
        [1, 1],
        "a session record naming no origin is tag 1 and its TLS byte, as before"
    );
    assert_eq!(engram_audit::AuditRecord::decode(&bytes), Some(before));
    for origin in ["socket", "in-process", "forwarded"] {
        let named = record(AuditEvent::session_opened_from(false, origin));
        let back = engram_audit::AuditRecord::decode(&named.encode()).expect("decodes");
        assert_eq!(back, named);
        assert!(matches!(back.event, AuditEvent::SessionOpened { origin: Some(ref o), .. } if o == origin));
    }
}

/// A namespace's drop names its namespace beside its realm, and a request and
/// its approval name what they ask (the R3 review of NEW-3): each
/// round-trips and exports the target it names, and a key record naming no
/// namespace and a privileged record naming no target are written exactly as
/// earlier builds wrote them, so a chain they wrote reads the same.
#[test]
fn a_namespace_drop_names_its_namespace_and_a_request_its_target() {
    let record = |event| engram_audit::AuditRecord {
        at_ms: 1,
        realm: T,
        actor: None,
        connection: None,
        count: 1,
        dropped: None,
        event,
    };
    let realm_wide = record(AuditEvent::key("destroy", T, 0));
    assert_eq!(
        realm_wide.encode()[15..],
        [&[10u8, 0, 0, 0, 7][..], b"destroy", &T.0.to_be_bytes(), &0u32.to_be_bytes()].concat(),
        "a key record naming no namespace is tag 10, as before"
    );
    let plain = record(AuditEvent::privileged("TRACE"));
    assert_eq!(plain.encode()[15..], [&[12u8, 0, 0, 0, 5][..], b"TRACE"].concat(), "nor a privileged one");
    let drop = record(AuditEvent::namespace_key("drop namespace", T, engram_key::Namespace(2), 0));
    let request = record(AuditEvent::privileged_on(
        "request DROP NAMESPACE",
        SchemaName("DROP NAMESPACE 2 FOR REALM 7".into()),
    ));
    for r in [&realm_wide, &plain, &drop, &request] {
        assert_eq!(engram_audit::AuditRecord::decode(&r.encode()).as_ref(), Some(r), "{r:?}");
    }
    assert!(matches!(
        drop.event,
        AuditEvent::Key { namespace: Some(engram_key::Namespace(2)), key_realm: T, .. }
    ));

    // The export names the namespace and the target, and only where there is
    // one.
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    for e in [&realm_wide, &plain, &drop, &request] {
        log.record(1_000, T, None, None, e.event.clone()).expect("record");
    }
    let lines: Vec<String> = log
        .entries_from(0)
        .iter()
        .map(|e| json_line(e, &engram_audit::open_entry(c.as_ref(), e).expect("open"), &|_| None, SubjectExport::Resolved))
        .collect();
    assert!(!lines[0].contains("\"namespace\"") && !lines[1].contains("\"target\""), "{lines:?}");
    assert!(lines[2].contains("\"key_realm\":7,\"namespace\":2,"), "{}", lines[2]);
    assert!(lines[3].contains("\"target\":\"DROP NAMESPACE 2 FOR REALM 7\""), "{}", lines[3]);
}

/// A column key's record names the graph it belongs to and the key, and a
/// refusal for unavailable keys the reference its client was told (the
/// remediation plan's audit follow-ups): each round-trips and exports what
/// it names, and only where it names it. A key record naming neither is
/// written exactly as earlier builds wrote it, so a chain they wrote reads
/// the same; and one in the layout that names them naming neither is one no
/// build writes, and is refused.
#[test]
fn a_column_key_record_names_its_graph_and_key() {
    let record = |event| engram_audit::AuditRecord {
        at_ms: 1,
        realm: T,
        actor: None,
        connection: None,
        count: 1,
        dropped: None,
        event,
    };
    let created = record(AuditEvent::column_key("create column key", T, engram_key::Namespace(1), "hr", 3));
    let refused = record(AuditEvent::keys_unavailable(T, [0xab; 6]));
    let plain = record(AuditEvent::key("destroy", T, 0));
    let dropped = record(AuditEvent::namespace_key("drop namespace", T, engram_key::Namespace(2), 0));
    for r in [&created, &refused, &plain, &dropped] {
        assert_eq!(engram_audit::AuditRecord::decode(&r.encode()).as_ref(), Some(r), "{r:?}");
    }
    assert!(matches!(
        &created.event,
        AuditEvent::Key { op, key_realm: T, namespace: Some(engram_key::Namespace(1)), column_key: Some(k), reference: None, values_deleted: None, epoch: 3 }
            if op == "create column key" && k.0 == "hr"
    ));
    assert!(matches!(
        &refused.event,
        AuditEvent::Key { op, key_realm: T, namespace: None, column_key: None, reference: Some([0xab, 0xab, 0xab, 0xab, 0xab, 0xab]), .. }
            if op == "unavailable"
    ));
    assert_eq!(
        plain.encode()[15..],
        [&[10u8, 0, 0, 0, 7][..], b"destroy", &T.0.to_be_bytes(), &0u32.to_be_bytes()].concat(),
        "a key record naming no column key and no reference is tag 10, as before"
    );
    assert_eq!(dropped.encode()[15], 20, "and one naming a namespace alone is tag 20, as before");
    // The layout that names a column key or a reference, naming neither.
    let mut neither = created.encode()[..15].to_vec();
    neither.extend_from_slice(&[30, 0, 0, 0, 1, b'x']);
    neither.extend_from_slice(&T.0.to_be_bytes());
    neither.extend_from_slice(&[0, 0, 0, 0]);
    neither.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(engram_audit::AuditRecord::decode(&neither), None, "a column key record naming nothing decoded");

    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    for e in [&created, &refused, &plain] {
        log.record(1_000, T, None, None, e.event.clone()).expect("record");
    }
    let lines: Vec<String> = log
        .entries_from(0)
        .iter()
        .map(|e| json_line(e, &engram_audit::open_entry(c.as_ref(), e).expect("open"), &|_| None, SubjectExport::Resolved))
        .collect();
    assert!(
        lines[0].contains("\"op\":\"create column key\",\"key_realm\":7,\"namespace\":1,\"column_key\":\"hr\",\"epoch\":3"),
        "{}",
        lines[0]
    );
    assert!(lines[1].contains("\"op\":\"unavailable\",\"key_realm\":7,\"reference\":\"abababababab\""), "{}", lines[1]);
    assert!(!lines[2].contains("\"column_key\"") && !lines[2].contains("\"reference\""), "{}", lines[2]);
}

/// A column key's drop that the server's next start finishes counts the
/// values left in the clear that it deletes (the remediation plan's audit
/// follow-ups): the record round-trips and exports the count, as
/// `values_deleted`, and only a record carrying one exports it. A record in
/// the layout naming a column key, a reference or a count, naming only a
/// count, decodes; naming none of them, it is refused.
#[test]
fn a_column_key_drop_record_carries_the_values_it_deletes() {
    let record = |event| engram_audit::AuditRecord {
        at_ms: 1,
        realm: T,
        actor: None,
        connection: None,
        count: 1,
        dropped: None,
        event,
    };
    let deleting = record(AuditEvent::column_key_deleting(
        "destroy column key resumed at boot",
        T,
        engram_key::Namespace(1),
        "hr",
        30,
    ));
    let none_left = record(AuditEvent::column_key_deleting(
        "destroy column key resumed at boot",
        T,
        engram_key::Namespace(1),
        "hr",
        0,
    ));
    let created = record(AuditEvent::column_key("create column key", T, engram_key::Namespace(1), "hr", 3));
    for r in [&deleting, &none_left, &created] {
        assert_eq!(engram_audit::AuditRecord::decode(&r.encode()).as_ref(), Some(r), "{r:?}");
    }
    assert!(matches!(
        &deleting.event,
        AuditEvent::Key { op, key_realm: T, namespace: Some(engram_key::Namespace(1)), column_key: Some(k), reference: None, values_deleted: Some(30), epoch: 0 }
            if op == "destroy column key resumed at boot" && k.0 == "hr"
    ));
    // The layout's flags, then the count, then the generation: a record
    // naming only a count decodes, as no build writes but the fuzz target
    // may find, and round-trips.
    let mut count_alone = deleting.encode()[..15].to_vec();
    count_alone.extend_from_slice(&[30, 0, 0, 0, 1, b'x']);
    count_alone.extend_from_slice(&T.0.to_be_bytes());
    count_alone.extend_from_slice(&[0, 0, 0, 1]);
    count_alone.extend_from_slice(&7u64.to_be_bytes());
    count_alone.extend_from_slice(&0u32.to_be_bytes());
    let decoded = engram_audit::AuditRecord::decode(&count_alone).expect("a record naming a count decodes");
    assert!(matches!(decoded.event, AuditEvent::Key { values_deleted: Some(7), column_key: None, .. }), "{decoded:?}");
    assert_eq!(decoded.encode(), count_alone, "and is written back byte for byte");

    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    for e in [&deleting, &none_left, &created] {
        log.record(1_000, T, None, None, e.event.clone()).expect("record");
    }
    let lines: Vec<String> = log
        .entries_from(0)
        .iter()
        .map(|e| json_line(e, &engram_audit::open_entry(c.as_ref(), e).expect("open"), &|_| None, SubjectExport::Resolved))
        .collect();
    assert!(
        lines[0].contains(
            "\"op\":\"destroy column key resumed at boot\",\"key_realm\":7,\"namespace\":1,\"column_key\":\"hr\",\"values_deleted\":30,\"epoch\":0"
        ),
        "{}",
        lines[0]
    );
    assert!(lines[1].contains("\"values_deleted\":0,"), "a drop that deletes nothing says so: {}", lines[1]);
    assert!(!lines[2].contains("\"values_deleted\""), "{}", lines[2]);
}

/// A quarantine of a chain that was missing says so, and round-trips through
/// the chain and the export; a quarantine of a chain that was there is
/// written exactly as earlier builds wrote it, tag 17, and exports no
/// `missing`.
#[test]
fn a_quarantine_of_a_missing_chain_says_so_and_one_of_a_chain_that_was_there_is_written_as_before() {
    let quarantined = |missing| AuditEvent::Quarantined {
        file: "audit.wal".into(),
        broken: None,
        last_good_hash: [3; 32],
        resumes_at: 9,
        missing,
    };
    let record = |event| engram_audit::AuditRecord {
        at_ms: 1,
        realm: Realm(0),
        actor: None,
        connection: None,
        count: 1,
        dropped: None,
        event,
    };
    let there = record(quarantined(false));
    let gone = record(quarantined(true));
    assert_eq!(there.encode()[15], 17, "a quarantine of a chain that was there is tag 17, as before");
    assert_eq!(gone.encode()[15], 23);
    assert_eq!(there.encode()[16..], gone.encode()[16..], "the two are laid out alike");
    for r in [&there, &gone] {
        assert_eq!(engram_audit::AuditRecord::decode(&r.encode()).as_ref(), Some(r), "{r:?}");
    }
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    for e in [&there, &gone] {
        log.record(1_000, Realm(0), None, None, e.event.clone()).expect("record");
    }
    let lines: Vec<String> = log
        .entries_from(0)
        .iter()
        .map(|e| json_line(e, &engram_audit::open_entry(c.as_ref(), e).expect("open"), &|_| None, SubjectExport::Resolved))
        .collect();
    assert!(!lines[0].contains("\"missing\""), "{}", lines[0]);
    assert!(lines[1].contains("\"file\":\"audit.wal\",\"missing\":true,"), "{}", lines[1]);
}

/// A failed or throttled login names the source it came from and the
/// principal its credential claimed, and a session's opening its source
/// (remediation plan M31). The log pseudonymises each in the subject table
/// as it appends the record, under the record's realm, so the chain holds
/// the pseudonym, the table resolves it, and no name reaches the chain. One
/// address is one pseudonym from record to record, whichever form of it a
/// listener reported; a source and a principal never share one, not even a
/// principal claimed under the issuer a source is held under; and an
/// erasure unlinks a claimed principal as it does an actor.
#[test]
fn a_login_record_names_its_source_and_claimed_principal_by_pseudonym() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    let failed = || {
        AuditEvent::auth_failed("basic", "the credentials did not verify")
            .naming(Some(Party::source("::ffff:203.0.113.9")), Some(Party::claimed("local", "mallory")))
    };
    let events = [
        failed(),
        failed(),
        AuditEvent::login_throttled(1).naming(Some(Party::source("203.0.113.9")), Some(Party::claimed(SOURCE_ISSUER, "203.0.113.9"))),
        AuditEvent::session_opened_from(false, "socket").naming(Some(Party::source("203.0.113.9")), None),
    ];
    let seqs: Vec<u64> = events
        .into_iter()
        .map(|e| log.record(1_000, Realm(0), None, Some(1), e).expect("record"))
        .collect();
    let back: Vec<AuditEvent> = seqs.iter().map(|s| log.read(*s).expect("opens").event).collect();
    let source = |e: &AuditEvent| e.source().and_then(Party::pseudonym).expect("a pseudonymous source");
    let claimed = |e: &AuditEvent| e.claimed().and_then(Party::pseudonym).expect("a pseudonymous claimed principal");
    for e in &back[1..] {
        assert_eq!(source(e), source(&back[0]), "one address, two pseudonyms: {e:?}");
    }
    assert_eq!(claimed(&back[1]), claimed(&back[0]), "one claimed principal, two pseudonyms");
    assert_ne!(claimed(&back[2]), source(&back[2]), "a principal claimed as the source issuer shares the source's pseudonym");
    assert!(back[3].claimed().is_none(), "a session's opening names no claimed principal");
    assert_eq!(log.resolve(source(&back[0])), Some((SOURCE_ISSUER, "203.0.113.9")));
    assert_eq!(log.resolve(claimed(&back[0])), Some(("local", "mallory")));
    for e in log.entries_from(0) {
        for needle in [&b"mallory"[..], b"203.0.113.9"] {
            assert!(
                !e.payload.windows(needle.len()).any(|w| w == needle),
                "seq {} carries {:?} in the clear",
                e.seq,
                String::from_utf8_lossy(needle)
            );
        }
    }

    // The export names both by pseudonym, and resolves them as it resolves an
    // actor: only where it resolves subjects.
    let resolve = |p| log.resolve(p).map(|(i, s)| (i.to_string(), s.to_string()));
    let line = |seq: u64, mode| {
        let e = &log.entries_from(seq)[0];
        json_line(e, &engram_audit::open_entry(c.as_ref(), e).expect("open"), &resolve, mode)
    };
    let (s, p) = (source(&back[0]).to_hex(), claimed(&back[0]).to_hex());
    let resolved = line(seqs[0], SubjectExport::Resolved);
    assert!(
        resolved.contains(&format!(
            "\"source\":\"{s}\",\"source_address\":\"203.0.113.9\",\"claimed\":\"{p}\",\"claimed_issuer\":\"local\",\"claimed_subject\":\"mallory\""
        )),
        "{resolved}"
    );
    let pseudonymous = line(seqs[0], SubjectExport::Pseudonymous);
    assert!(pseudonymous.contains(&format!("\"source\":\"{s}\",\"claimed\":\"{p}\"")), "{pseudonymous}");
    assert!(!pseudonymous.contains("203.0.113.9") && !pseudonymous.contains("mallory"), "{pseudonymous}");
    let opened = line(seqs[3], SubjectExport::Resolved);
    assert!(opened.contains(&format!("\"origin\":\"socket\",\"source\":\"{s}\",\"source_address\":\"203.0.113.9\"")), "{opened}");

    // An erasure of the principal it claimed unlinks it.
    log.erase_subject(Realm(0), "local", "mallory", 2_000).expect("erase");
    assert_eq!(log.resolve(claimed(&back[0])), None, "an erased claimed principal still resolves");

    // A tenant's subject is erased under its own realm, and the logins that
    // claimed it did so before any realm was known, under the system realm's:
    // its erasure unlinks those claims too, and records that under the realm
    // the claims were made in.
    let pre = log
        .record(
            3_000,
            Realm(0),
            None,
            Some(2),
            AuditEvent::auth_failed("basic", "the credentials did not verify")
                .naming(Some(Party::source("203.0.113.9")), Some(Party::claimed("local", "alice"))),
        )
        .expect("record");
    let alice = claimed(&log.read(pre).expect("opens").event);
    assert_eq!(log.resolve(alice), Some(("local", "alice")));
    log.erase_subject(T, "local", "alice", 4_000).expect("erase");
    assert_eq!(log.resolve(alice), None, "a tenant subject's erasure left the principal its failed logins claimed resolvable");
    let erased: Vec<(Realm, AuditEvent)> = log
        .entries_from(pre + 1)
        .iter()
        .map(|e| {
            let r = engram_audit::open_entry(c.as_ref(), e).expect("open");
            (r.realm, r.event)
        })
        .collect();
    assert!(
        erased.contains(&(Realm(0), AuditEvent::Erased { pseudonym: alice })),
        "the claim's erasure is not recorded under the system realm: {erased:?}"
    );
}

/// A session's opening names its source before its peer has sent a byte, so
/// a peer can mint a party with every connection, from address after address
/// of one /64. Those parties took their places among every other party's, the
/// oldest let go first: a run of connections pushed out the source and the
/// claimed principal of every failed login before it, whose pseudonyms then
/// no longer resolved, and whose next failure was given new ones. A session's
/// source is held apart from what a refused login names, and lets go only
/// another session's: after the flood the failed login's parties still
/// resolve, and its next failure names the same two pseudonyms.
#[test]
fn a_flood_of_connections_from_one_prefix_leaves_an_earlier_failed_logins_parties_resolvable() {
    let table = Arc::new(MemoryKeyTable::new());
    let c = cipher(&ring(&table));
    let mut log = memory_log(Arc::clone(&c));
    let failed = || {
        AuditEvent::auth_failed("basic", "the credentials did not verify")
            .naming(Some(Party::source("198.51.100.7")), Some(Party::claimed("local", "mallory")))
    };
    let named = |log: &AuditLog, seq: u64| {
        let e = log.read(seq).expect("opens").event;
        (
            e.source().and_then(Party::pseudonym).expect("a source"),
            e.claimed().and_then(Party::pseudonym).expect("a claimed principal"),
        )
    };
    let first = log.record(1_000, Realm(0), None, Some(1), failed()).expect("record");
    let (source, claimed) = named(&log, first);
    let flood = engram_audit::PARTIES_HELD as u64 + 1_000;
    for i in 0..flood {
        let address = format!("2001:db8::{:x}:{:x}", i >> 16, i & 0xffff);
        let opened = AuditEvent::session_opened_from(false, "socket").naming(Some(Party::source(&address)), None);
        log.append(2_000, Realm(0), None, Some(2 + i), opened).expect("opened");
    }
    log.sync().expect("sync");
    assert_eq!(log.resolve(source), Some((SOURCE_ISSUER, "198.51.100.7")), "a flood of connections let go a failed login's source");
    assert_eq!(log.resolve(claimed), Some(("local", "mallory")), "a flood of connections let go a failed login's claimed principal");
    let again = log.record(3_000, Realm(0), None, Some(flood + 2), failed()).expect("record");
    assert_eq!(named(&log, again), (source, claimed), "the failed login's next failure was given new pseudonyms");

    // What the flood let go is on the chain — every source of its one group
    // but the ones still held — by the sync that made it durable, filed under
    // the realm that held them, and exported as a loss.
    let let_go: Vec<(u64, Realm, AuditEvent)> = log
        .entries_from(0)
        .iter()
        .map(|e| (e.seq, engram_audit::open_entry(c.as_ref(), e).expect("open")))
        .filter(|(_, r)| matches!(r.event, AuditEvent::PartiesLetGo { .. }))
        .map(|(seq, r)| (seq, r.realm, r.event))
        .collect();
    let lost = flood - GROUP_SESSION_SOURCES as u64;
    assert_eq!(
        let_go.iter().map(|(_, r, e)| (*r, e.clone())).collect::<Vec<_>>(),
        [(Realm(0), AuditEvent::PartiesLetGo { sessions: lost, logins: 0 })],
        "the parties the flood let go are not on the chain as one record"
    );
    let e = &log.entries_from(let_go[0].0)[0];
    let rec = engram_audit::open_entry(c.as_ref(), e).expect("open");
    let line = json_line(e, &rec, &|_| None, SubjectExport::Resolved);
    assert!(line.contains(&format!("\"event\":\"parties_let_go\",\"realm\":0,\"sessions\":{lost},\"logins\":0")), "{line}");
    assert!(syslog_frame(&rec, &line, "h", 1).contains("<108>"), "a record of parties let go is not exported as a loss");
}

/// A tenant's parties — the source of a session whose credential failed it
/// later — are its realm's, and a flood of failed logins before login, each
/// claiming a principal of its own, lets none of them go: what a client not
/// yet logged on sends is held, and let go, among the system realm's
/// parties alone.
#[test]
fn a_flood_of_failed_logins_lets_go_none_of_a_tenants_parties() {
    let table = Arc::new(MemoryKeyTable::new());
    let c = cipher(&ring(&table));
    let mut log = memory_log(Arc::clone(&c));
    let ended = AuditEvent::auth_failed("session", "the credential expired").naming(Some(Party::source("192.0.2.5")), None);
    let seq = log.record(1_000, T, Some(alice()), Some(1), ended).expect("record");
    let tenants = log.read(seq).expect("opens").event.source().and_then(Party::pseudonym).expect("a source");
    for i in 0..engram_audit::PARTIES_HELD as u64 + 1_000 {
        let address = format!("2001:db8::{:x}:{:x}", i >> 16, i & 0xffff);
        let failed = AuditEvent::auth_failed("basic", "the credentials did not verify")
            .naming(Some(Party::source(&address)), Some(Party::claimed("local", &format!("user-{i}"))));
        log.append(2_000, Realm(0), None, Some(2 + i), failed).expect("failed");
    }
    log.sync().expect("sync");
    assert_eq!(log.resolve(tenants), Some((SOURCE_ISSUER, "192.0.2.5")), "a flood before login let go a tenant's party");
    let let_go: Vec<(Realm, AuditEvent)> = log
        .entries_from(0)
        .iter()
        .map(|e| engram_audit::open_entry(c.as_ref(), e).expect("open"))
        .filter(|r| matches!(r.event, AuditEvent::PartiesLetGo { .. }))
        .map(|r| (r.realm, r.event))
        .collect();
    let minted = 2 * (PARTIES_HELD as u64 + 1_000);
    assert_eq!(
        let_go,
        [(Realm(0), AuditEvent::PartiesLetGo { sessions: 0, logins: minted - GROUP_LOGIN_PARTIES as u64 })],
        "what the flood let go is not on the chain, under the system realm alone"
    );
}

/// A party is whatever a client sends — an address, a claimed principal —
/// so a flood of them grew the subject table for good. Each kind is held to
/// its bound in each group of its realm, the least recently named let go
/// first: a flood across every group, of sessions' sources and of logins'
/// parties both, holds the system realm to `PARTIES_HELD`, the parties'
/// bytes stop growing, and no subject — an identity the policy knows — is let
/// go for a party, nor is anything asked of the subjects' bytes. Every party
/// let go is counted. The parties are written apart from the subjects, which
/// are written exactly as earlier builds wrote them, and both round-trip; a
/// party in no group of its realm, or held as nothing, is in bytes no build
/// writes.
#[test]
fn a_flood_of_sources_and_claims_holds_the_subject_table_to_its_bound() {
    let rng = DeterministicKeyRng::from_seed(9);
    let mut t = Subjects::new();
    let alice = t.pseudonym(Realm(0), "local", "alice", &rng).expect("a subject");
    let subjects = t.encode();
    assert_eq!(subjects[0], 1, "the subjects are written as before");
    let changes = t.changes();
    assert_eq!(t.pseudonym(Realm(0), "local", "alice", &rng).expect("again"), alice);
    assert_eq!(t.changes(), changes, "looking up a subject changed the table");
    let first = t.source_pseudonym(Realm(0), "198.51.100.1", Held::BySession, &rng).expect("a source");
    let claim = t.claimed_pseudonym(Realm(0), "local", "mallory", "198.51.100.1", &rng).expect("a claim");
    assert!(t.party_changes() > 0, "minting a party did not change the parties");
    // Of one width, so the bytes measure the table and not the names.
    let address = |i: u32| format!("forwarded:client-{i:08}");
    let mint = |t: &mut Subjects, i: u32| {
        t.source_pseudonym(Realm(0), &address(i), Held::BySession, &rng).expect("a source");
        t.claimed_pseudonym(Realm(0), "local", &format!("user-{i:08}"), &address(i), &rng).expect("a claim");
    };
    let held = PARTIES_HELD as u32;
    for i in 0..4 * held {
        mint(&mut t, i);
    }
    assert_eq!(t.parties_held(), PARTIES_HELD, "a flood across every group does not fill each to its bound");
    let at_bound = t.encode_parties().len();
    for i in 4 * held..5 * held {
        mint(&mut t, i);
    }
    assert_eq!(t.parties_held(), PARTIES_HELD, "the parties grew past their bound");
    let now = t.encode_parties().len();
    assert!(now <= at_bound + 1024, "the parties' bytes grew past the bound: {at_bound} to {now}");
    assert_eq!(t.resolve(first), None, "the stalest source still resolves past the bound");
    assert_eq!(t.resolve(claim), None, "the stalest claim still resolves past the bound");
    assert_eq!(t.resolve(alice), Some(("local", "alice")), "a subject was let go for a party");
    assert_eq!((t.encode(), t.changes()), (subjects, changes), "a flood of parties changed what the subjects write");
    let minted = 5 * u64::from(held) + 1;
    let groups = u64::from(PARTY_GROUPS);
    assert_eq!(
        t.take_let_go(),
        [(
            Realm(0),
            LetGo {
                sessions: minted - groups * GROUP_SESSION_SOURCES as u64,
                logins: minted - groups * GROUP_LOGIN_PARTIES as u64,
            }
        )],
        "the parties let go are not all counted"
    );
    let last = address(5 * held - 1);
    let newest = t.source_pseudonym(Realm(0), &last, Held::BySession, &rng).expect("held");
    assert_eq!(t.resolve(newest), Some((SOURCE_ISSUER, last.as_str())));

    let parties = t.encode_parties();
    let mut back = Subjects::decode(&t.encode()).expect("decode");
    back.restore_parties(&parties).expect("restore");
    assert_eq!((back.encode(), back.encode_parties()), (t.encode(), parties.clone()), "the table does not round-trip");
    assert_eq!(back.resolve(newest), Some((SOURCE_ISSUER, last.as_str())));
    assert_eq!(back.resolve(alice), Some(("local", "alice")));

    // One party, its group and what held it last in its bytes.
    let mut one = Subjects::new();
    one.source_pseudonym(Realm(3), "192.0.2.1", Held::ByLogin, &rng).expect("a source");
    let bytes = one.encode_parties();
    let n = bytes.len();
    for (at, b) in [(n - 3, 0xFFu8), (n - 2, 1), (n - 1, 2)] {
        let mut forged = bytes.clone();
        forged[at] = b;
        assert_eq!(
            Subjects::new().restore_parties(&forged),
            Err(engram_audit::SubjectsError::Malformed),
            "bytes no build writes were restored"
        );
    }
}

/// A record of the parties the subject table let go is tag 27, and
/// round-trips; one counting none is one no build writes.
#[test]
fn a_record_of_parties_let_go_round_trips_and_one_of_none_is_refused() {
    let record = |event| engram_audit::AuditRecord {
        at_ms: 1,
        realm: Realm(0),
        actor: None,
        connection: None,
        count: 1,
        dropped: None,
        event,
    };
    let let_go = record(AuditEvent::parties_let_go(LetGo { sessions: 3, logins: 4 }));
    let bytes = let_go.encode();
    assert_eq!(bytes[15..], [&[27u8][..], &3u64.to_be_bytes(), &4u64.to_be_bytes()].concat());
    assert_eq!(engram_audit::AuditRecord::decode(&bytes), Some(let_go));
    assert_eq!(
        engram_audit::AuditRecord::decode(&record(AuditEvent::parties_let_go(LetGo::default())).encode()),
        None,
        "a record of no party let go decoded"
    );
}

/// A party is written as its pseudonym — tag 24 for a failed login, 25 for a
/// throttled one and 26 for a session's opening — and round-trips. A record
/// naming none is written exactly as earlier builds wrote it, so a chain they
/// wrote reads the same; a party the log has not yet pseudonymised is written
/// as none, never by its name, and its debug form names nobody; and a record
/// in a layout that names parties but names none is one no build writes.
#[test]
fn a_party_is_written_as_its_pseudonym_and_never_by_its_name() {
    let record = |event| engram_audit::AuditRecord {
        at_ms: 1,
        realm: Realm(0),
        actor: None,
        connection: None,
        count: 1,
        dropped: None,
        event,
    };
    let (s, p) = (
        Party::pseudonymous(engram_audit::Pseudonym([7; 16])),
        Party::pseudonymous(engram_audit::Pseudonym([8; 16])),
    );
    let failed = || AuditEvent::auth_failed("basic", "x");
    let plain = record(failed());
    assert_eq!(plain.encode()[15..], [&[4u8, 0, 0, 0, 5][..], b"basic", &[0, 0, 0, 1], b"x"].concat(), "as before");
    assert_eq!(record(AuditEvent::login_throttled(3)).encode()[15], 6, "as before");
    assert_eq!(record(AuditEvent::session_opened_from(true, "socket")).encode()[15], 18, "as before");
    let named = [
        (24, record(failed().naming(Some(s.clone()), Some(p.clone())))),
        (24, record(failed().naming(None, Some(p.clone())))),
        (25, record(AuditEvent::login_throttled(3).naming(Some(s.clone()), None))),
        (26, record(AuditEvent::session_opened(true).naming(Some(s.clone()), None))),
        (26, record(AuditEvent::session_opened_from(false, "socket").naming(Some(s.clone()), Some(p.clone())))),
    ];
    for (tag, r) in &named {
        let bytes = r.encode();
        assert_eq!(bytes[15], *tag, "{r:?}");
        assert_eq!(engram_audit::AuditRecord::decode(&bytes).as_ref(), Some(r), "{r:?}");
    }
    assert!(named[4].1.event.claimed().is_none(), "a session's opening took a claimed principal");

    let clear = record(failed().naming(Some(Party::source("203.0.113.9")), Some(Party::claimed("local", "mallory"))));
    assert_eq!(clear.encode(), plain.encode(), "a party not yet pseudonymised was written");
    let shown = format!("{clear:?}");
    assert!(!shown.contains("mallory") && !shown.contains("203.0.113.9"), "{shown}");
    assert_eq!(
        Party::claimed("local", &"m".repeat(4 * engram_audit::PARTY_BYTES)).named().map(|(_, s)| s.len()),
        Some(engram_audit::PARTY_BYTES + '…'.len_utf8()),
        "a long claimed name is kept whole"
    );

    let mut forged = plain.encode();
    forged[15] = 24;
    forged.extend_from_slice(&[0, 0]);
    assert_eq!(engram_audit::AuditRecord::decode(&forged), None, "a failed login naming no party in tag 24 decoded");
}

/// A DDL record names its target (remediation plan L13) — the role, a grant's
/// effect, action, resource, condition and expiry, and a binding's grantee —
/// as tag 28, and round-trips. The grantee is pseudonymised as the subject itself, under the
/// record's realm: the pseudonym its own records carry there, which the
/// export resolves and an erasure of the subject unlinks. A DDL record naming
/// no target is written exactly as earlier builds wrote it; a grantee the log
/// has not pseudonymised is written as none, never by its name; and a record
/// in tag 28 whose target names nothing is one no build writes.
#[test]
fn a_ddl_record_names_its_target_and_its_grantee_by_the_subjects_own_pseudonym() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    let tad = Actor {
        realm: T,
        issuer: "local",
        subject: "tad",
    };
    let own = log.record(1, T, Some(alice()), None, AuditEvent::auth_succeeded("oidc")).expect("alice's logon");
    let grant = engram_audit::DdlTarget::role("analysts", Some(T))
        .privilege(Some("DENY"), "READ", SchemaName("graph 7/1 nodes Payroll".into()))
        .limited(Some("attr.team = 'x'".into()), None);
    let expiring = engram_audit::DdlTarget::role("analysts", Some(T))
        .privilege(Some("GRANT"), "READ", SchemaName("graph 7/1".into()))
        .limited(None, Some(32_472_144_000_000));
    let bind = engram_audit::DdlTarget::role("analysts", Some(T))
        .grantee(Party::subject("https://idp.example", "alice@corp.example"));
    let granted = log.record(2, T, Some(tad), None, AuditEvent::ddl_on("DENY", digest(1), grant.clone())).expect("deny");
    let bound = log.record(3, T, Some(tad), None, AuditEvent::ddl_on("GRANT ROLE", digest(2), bind)).expect("bind");
    let listed = log.record(4, T, Some(tad), None, AuditEvent::ddl("SHOW ROLES", digest(3))).expect("listing");
    let expires = log
        .record(4, T, Some(tad), None, AuditEvent::ddl_on("GRANT", digest(8), expiring.clone()))
        .expect("a time-boxed grant");

    let alice_is = log.read(own).expect("opens").actor.expect("alice's pseudonym");
    let AuditEvent::Ddl { target: Some(t), .. } = log.read(bound).expect("opens").event else {
        panic!("the binding's record names no target");
    };
    let grantee = t.grantee.as_ref().and_then(Party::pseudonym).expect("a pseudonymous grantee");
    assert_eq!(grantee, alice_is, "the grantee is not the pseudonym alice's own records carry");
    assert_eq!((t.role, t.role_realm), (Some(SchemaName("analysts".into())), Some(T)));
    assert_eq!(log.resolve(grantee), Some(("https://idp.example", "alice@corp.example")));
    let AuditEvent::Ddl { target: Some(t), .. } = log.read(granted).expect("opens").event else {
        panic!("the deny's record names no target");
    };
    assert_eq!(*t, grant, "the deny's target did not round-trip through the chain");
    let AuditEvent::Ddl { target: Some(t), .. } = log.read(expires).expect("opens").event else {
        panic!("the time-boxed grant's record names no target");
    };
    assert_eq!(*t, expiring, "the time-boxed grant's target did not round-trip through the chain");
    assert!(matches!(log.read(listed).expect("opens").event, AuditEvent::Ddl { target: None, .. }));
    for e in log.entries_from(0) {
        for needle in [&b"alice"[..], b"analysts", b"Payroll", b"attr.team"] {
            assert!(
                !e.payload.windows(needle.len()).any(|w| w == needle),
                "seq {} carries {:?} in plaintext",
                e.seq,
                String::from_utf8_lossy(needle)
            );
        }
    }

    // The export names each field where there is one, and resolves the
    // grantee where it resolves subjects.
    let resolve = |p| log.resolve(p).map(|(i, s)| (i.to_string(), s.to_string()));
    let line = |seq: u64, subjects| {
        let e = &log.entries_from(0)[seq as usize];
        json_line(e, &engram_audit::open_entry(c.as_ref(), e).expect("open"), &resolve, subjects)
    };
    let l = line(granted, SubjectExport::Resolved);
    for field in [
        "\"role\":\"analysts\"",
        "\"role_realm\":7,",
        "\"effect\":\"DENY\"",
        "\"action\":\"READ\"",
        "\"resource\":\"graph 7/1 nodes Payroll\"",
        "\"condition\":\"attr.team = 'x'\"",
    ] {
        assert!(l.contains(field), "no {field} in {l}");
    }
    assert!(!l.contains("\"grantee\""), "a deny to a role names a grantee: {l}");
    assert!(!l.contains("\"valid_until_ms\""), "a deny that does not expire names an expiry: {l}");
    let l = line(expires, SubjectExport::Resolved);
    assert!(l.contains("\"valid_until_ms\":32472144000000"), "a time-boxed grant does not say when it stops: {l}");
    assert!(!l.contains("\"condition\""), "an unconditioned grant names a condition: {l}");
    let l = line(bound, SubjectExport::Resolved);
    assert!(l.contains(&format!("\"grantee\":\"{}\"", grantee.to_hex())), "{l}");
    assert!(l.contains("\"grantee_issuer\":\"https://idp.example\",\"grantee_subject\":\"alice@corp.example\""), "{l}");
    assert!(
        !l.contains("\"effect\"") && !l.contains("\"action\"") && !l.contains("\"condition\""),
        "a binding names a privilege: {l}"
    );
    let l = line(bound, SubjectExport::Pseudonymous);
    assert!(l.contains("\"grantee\"") && !l.contains("alice"), "a pseudonymous export named the grantee: {l}");
    let l = line(listed, SubjectExport::Resolved);
    assert!(!l.contains("\"role\"") && !l.contains("\"grantee\""), "a listing names a target: {l}");

    // An erasure of the subject in the realm unlinks its grantee too.
    log.erase_subject(T, "https://idp.example", "alice@corp.example", 5).expect("erase");
    assert_eq!(log.resolve(grantee), None, "an erased subject still resolves as a grantee");

    // The bytes: no target is tag 9, as before; a target is tag 28.
    let record = |event| engram_audit::AuditRecord {
        at_ms: 1,
        realm: T,
        actor: None,
        connection: None,
        count: 1,
        dropped: None,
        event,
    };
    let plain = record(AuditEvent::ddl("SHOW ROLES", digest(3)));
    assert_eq!(plain.encode()[15..], [&[9u8, 0, 0, 0, 10][..], b"SHOW ROLES", &[3; 32]].concat(), "as before");
    let named = [
        record(AuditEvent::ddl_on("CREATE ROLE", digest(4), engram_audit::DdlTarget::role("analysts", None))),
        record(AuditEvent::ddl_on("REVOKE", digest(5), grant.clone())),
        record(AuditEvent::ddl_on(
            "GRANT",
            digest(7),
            engram_audit::DdlTarget::default().limited(None, Some(1)),
        )),
        record(AuditEvent::ddl_on(
            "REVOKE ROLE",
            digest(6),
            engram_audit::DdlTarget::default().grantee(Party::pseudonymous(engram_audit::Pseudonym([7; 16]))),
        )),
    ];
    for r in &named {
        let bytes = r.encode();
        assert_eq!(bytes[15], 28, "{r:?}");
        assert_eq!(engram_audit::AuditRecord::decode(&bytes).as_ref(), Some(r), "{r:?}");
    }
    let clear = |t: engram_audit::DdlTarget| {
        record(AuditEvent::ddl_on("GRANT ROLE", digest(2), t.grantee(Party::subject("local", "mallory"))))
    };
    let unnamed = record(AuditEvent::ddl("GRANT ROLE", digest(2)));
    assert_eq!(clear(engram_audit::DdlTarget::default()).encode(), unnamed.encode(), "a grantee was written by its name");
    let role_only = record(AuditEvent::ddl_on("GRANT ROLE", digest(2), engram_audit::DdlTarget::role("analysts", None)));
    assert_eq!(
        clear(engram_audit::DdlTarget::role("analysts", None)).encode(),
        role_only.encode(),
        "a grantee was written by its name"
    );
    let shown = format!("{:?}", clear(engram_audit::DdlTarget::default()));
    assert!(!shown.contains("mallory"), "{shown}");
    let mut forged = unnamed.encode();
    forged[15] = 28;
    forged.extend_from_slice(&[0; 8]);
    assert_eq!(engram_audit::AuditRecord::decode(&forged), None, "a DDL record naming no target in tag 28 decoded");
}

/// A single sign-on logon whose token's metadata was not all taken says how
/// many entries were left out, as tag 29, and round-trips through the chain
/// and the export; a logon that lost none is written exactly as earlier
/// builds wrote it, exports no count, and a count of none in tag 29 is one no
/// build writes.
#[test]
fn a_logon_that_lost_metadata_says_how_many_and_one_that_lost_none_is_written_as_before() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    let lossy = AuditEvent::auth_succeeded_omitting("oidc", 3);
    let lost = log.record(1, T, Some(alice()), None, lossy.clone()).expect("a lossy logon");
    let whole = log.record(2, T, Some(alice()), None, AuditEvent::auth_succeeded("oidc")).expect("a logon");
    assert_eq!(log.read(lost).expect("opens").event, lossy);
    let resolve = |p| log.resolve(p).map(|(i, s)| (i.to_string(), s.to_string()));
    let line = |seq: u64| {
        let e = &log.entries_from(0)[seq as usize];
        json_line(e, &engram_audit::open_entry(c.as_ref(), e).expect("open"), &resolve, SubjectExport::Resolved)
    };
    assert!(line(lost).contains("\"method\":\"oidc\",\"metadata_not_taken\":3"), "{}", line(lost));
    assert!(!line(whole).contains("metadata_not_taken"), "{}", line(whole));

    let record = |event| engram_audit::AuditRecord {
        at_ms: 1,
        realm: T,
        actor: None,
        connection: None,
        count: 1,
        dropped: None,
        event,
    };
    let plain = record(AuditEvent::auth_succeeded("oidc"));
    assert_eq!(plain.encode()[15..], [&[3u8, 0, 0, 0, 4][..], b"oidc"].concat(), "as before");
    assert_eq!(record(AuditEvent::auth_succeeded_omitting("oidc", 0)).encode(), plain.encode(), "a count of none was written");
    let counted = record(lossy);
    let bytes = counted.encode();
    assert_eq!(bytes[15..], [&[29u8, 0, 0, 0, 4][..], b"oidc", &3u32.to_be_bytes()].concat());
    assert_eq!(engram_audit::AuditRecord::decode(&bytes), Some(counted));
    let mut forged = bytes.clone();
    let at = forged.len() - 4;
    forged[at..].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(engram_audit::AuditRecord::decode(&forged), None, "a lossy logon that lost none decoded");
}

/// A record counting a refusal repeated within its interval (remediation plan
/// M28) says how many events it stands for, round-trips through the chain and
/// the export, and leaves a record of one event exactly as earlier builds
/// wrote it — so a chain they wrote reads the same, and they read a chain
/// with no counted record in it.
#[test]
fn a_counted_record_round_trips_and_a_record_of_one_event_is_written_as_before() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    let throttled = AuditEvent::login_throttled(41);
    let one = log.record(1_000, T, None, Some(3), throttled.clone()).expect("one");
    let seq = log.append_counted(2_000, T, Some(alice()), Some(4), throttled.clone(), 41).expect("counted");
    log.sync().expect("sync");
    assert_eq!(log.read(one).expect("opens").count, 1);
    let back = log.read(seq).expect("opens");
    assert_eq!((back.count, back.event, back.connection), (41, throttled, Some(4)));

    // The bytes: one event is format 1, as before; a count is format 2.
    let single = engram_audit::AuditRecord {
        at_ms: 1,
        realm: T,
        actor: None,
        connection: None,
        count: 1,
        dropped: None,
        event: AuditEvent::tls_refused(),
    };
    assert_eq!(single.encode(), [&[1u8][..], &1u64.to_be_bytes(), &T.0.to_be_bytes(), &[0, 0, 5]].concat());
    let counted = engram_audit::AuditRecord { count: 9, ..single.clone() };
    let bytes = counted.encode();
    assert_eq!(bytes[0], 2);
    assert_eq!(engram_audit::AuditRecord::decode(&bytes), Some(counted));
    // A counted record of fewer than two is one no build writes.
    for n in [0u64, 1] {
        let mut forged = bytes.clone();
        forged[15..23].copy_from_slice(&n.to_be_bytes());
        assert_eq!(engram_audit::AuditRecord::decode(&forged), None, "a counted record of {n} decoded");
    }

    // The export names the count only where there is more than one.
    let resolve = |p| log.resolve(p).map(|(i, s)| (i.to_string(), s.to_string()));
    let lines: Vec<String> = log
        .entries_from(0)
        .iter()
        .map(|e| json_line(e, &engram_audit::open_entry(c.as_ref(), e).expect("open"), &resolve, SubjectExport::Resolved))
        .collect();
    assert!(!lines[one as usize].contains("\"count\""), "{}", lines[one as usize]);
    assert!(lines[seq as usize].contains("\"count\":41,"), "{}", lines[seq as usize]);
}

/// Lazy events the server dropped for want of room took no sequence number,
/// so the chain showed no gap for them (remediation plan M34). Reported to the
/// log, the next record appended carries how many and since which record —
/// reports not yet carried added together, from the earlier record — and the
/// record after it carries none: a loss is on the record once. The report
/// round-trips through the chain and the export, syslog says it as a warning,
/// and a record reporting none is written exactly as before.
#[test]
fn a_record_reporting_dropped_lazy_events_round_trips_and_is_reported_once() {
    use engram_audit::{AuditRecord, Dropped, open_entry};
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    let first = log.record(1_000, T, None, Some(1), AuditEvent::session_opened(false)).expect("first");
    log.report_dropped(0, first + 9);
    assert_eq!(log.dropped(), None, "a report of no events is no report");
    log.report_dropped(2, first);
    log.report_dropped(3, first + 5);
    assert_eq!(log.dropped(), Some(Dropped { events: 5, since: first }));
    let carrying = log.record(2_000, T, None, Some(2), AuditEvent::session_opened(false)).expect("carrying");
    assert_eq!(log.dropped(), None, "a report on a record is no longer pending");
    let after = log.record(3_000, T, None, Some(3), AuditEvent::tls_refused()).expect("after");
    assert_eq!(log.read(first).expect("opens").dropped, None);
    assert_eq!(log.read(carrying).expect("opens").dropped, Some(Dropped { events: 5, since: first }));
    assert_eq!(log.read(after).expect("opens").dropped, None, "a loss is reported once");

    // The bytes: a report is format 3 — format 2's layout, its count at
    // least one, then the events and the record they were dropped since.
    let single = AuditRecord {
        at_ms: 1,
        realm: T,
        actor: None,
        connection: None,
        count: 1,
        dropped: None,
        event: AuditEvent::tls_refused(),
    };
    let reporting = AuditRecord {
        dropped: Some(Dropped { events: 7, since: 41 }),
        ..single.clone()
    };
    let bytes = reporting.encode();
    assert_eq!(
        bytes,
        [
            &[3u8][..],
            &1u64.to_be_bytes(),
            &T.0.to_be_bytes(),
            &[0, 0],
            &1u64.to_be_bytes(),
            &7u64.to_be_bytes(),
            &41u64.to_be_bytes(),
            &[5],
        ]
        .concat()
    );
    assert_eq!(AuditRecord::decode(&bytes), Some(reporting.clone()));
    let counted_too = AuditRecord { count: 9, ..reporting.clone() };
    assert_eq!(AuditRecord::decode(&counted_too.encode()), Some(counted_too));
    // A report whose count or events are none is one no build writes.
    for at in [15usize, 23] {
        let mut forged = bytes.clone();
        forged[at..at + 8].copy_from_slice(&0u64.to_be_bytes());
        assert_eq!(AuditRecord::decode(&forged), None, "a report with nothing at byte {at} decoded");
    }
    // And one built by hand reporting no events is written as no report.
    let nothing = AuditRecord {
        dropped: Some(Dropped { events: 0, since: 3 }),
        ..single.clone()
    };
    assert_eq!(nothing.encode(), single.encode());

    // The export names the loss on the record reporting it, and nowhere else.
    let lines: Vec<String> = log
        .entries_from(0)
        .iter()
        .map(|e| json_line(e, &open_entry(c.as_ref(), e).expect("open"), &|_| None, SubjectExport::Resolved))
        .collect();
    assert!(!lines[first as usize].contains("\"dropped\""), "{}", lines[first as usize]);
    assert!(
        lines[carrying as usize].contains(&format!("\"dropped\":5,\"dropped_since\":{first},")),
        "{}",
        lines[carrying as usize]
    );
    assert!(!lines[after as usize].contains("\"dropped\""), "{}", lines[after as usize]);
    let rec = open_entry(c.as_ref(), &log.entries_from(carrying)[0]).expect("open");
    assert!(
        syslog_frame(&rec, &lines[carrying as usize], "host", 1)
            .split_once(' ')
            .is_some_and(|(_, msg)| msg.starts_with("<108>1 ")),
        "a record reporting a loss is a warning"
    );
}

/// An export target out past its threshold (remediation plan M34) is a
/// record of the trail's own: the target by its place among the exports,
/// how long it had been out, and whether it delivers again. It round-trips
/// through the chain and the export, and syslog says the outage's start as a
/// warning and its end as a notice.
#[test]
fn an_export_outage_record_names_its_target_and_round_trips() {
    use engram_audit::open_entry;
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    let out = AuditEvent::ExportOutage {
        target: 1,
        out_ms: 300_250,
        recovered: false,
    };
    let back = AuditEvent::ExportOutage {
        target: 1,
        out_ms: 301_000,
        recovered: true,
    };
    assert_eq!((out.class(), out.name()), (EventClass::Privileged, "export_outage"));
    let a = log.record(1_000, T, None, None, out.clone()).expect("out");
    let b = log.record(2_000, T, None, None, back.clone()).expect("back");
    assert_eq!(log.read(a).expect("opens").event, out);
    assert_eq!(log.read(b).expect("opens").event, back);
    let frames: Vec<(String, String)> = [a, b]
        .iter()
        .map(|&seq| {
            let e = &log.entries_from(seq)[0];
            let rec = open_entry(c.as_ref(), e).expect("open");
            let line = json_line(e, &rec, &|_| None, SubjectExport::Resolved);
            // Past its octet count, the message.
            let frame = syslog_frame(&rec, &line, "host", 1);
            let msg = frame.split_once(' ').expect("an octet-counted frame").1.to_string();
            (line, msg)
        })
        .collect();
    assert!(
        frames[0].0.contains("\"event\":\"export_outage\"")
            && frames[0].0.contains("\"export_target\":1,\"out_ms\":300250,\"recovered\":false"),
        "{}",
        frames[0].0
    );
    assert!(frames[1].0.contains("\"export_target\":1,\"out_ms\":301000,\"recovered\":true"), "{}", frames[1].0);
    assert!(frames[0].1.starts_with("<108>1 "), "an outage is a warning: {}", frames[0].1);
    assert!(frames[1].1.starts_with("<109>1 "), "its end is a notice: {}", frames[1].1);
}

/// A refusal of service because a realm's keys are unavailable — the `key`
/// record with the `op` `unavailable` that opens each outage, a statement's
/// naming the reference its client was told and a bookmark's naming its
/// key's generation — goes to syslog at warning, with every other refusal
/// (the owner's decision of 2026-10-17). It went at notice, as a key's
/// creation or rotation goes, so a collector that alerts on warnings
/// missed an outage that refused statements.
#[test]
fn a_keys_unavailable_refusal_goes_to_syslog_at_warning() {
    use engram_audit::open_entry;
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    for (event, severity) in [
        (AuditEvent::keys_unavailable(T, [0xab; 6]), "<108>1 "),
        (AuditEvent::key("unavailable", T, 3), "<108>1 "),
        // The control: a key's rotation is no refusal, and stays a notice.
        (AuditEvent::key("rotate", T, 3), "<109>1 "),
    ] {
        let seq = log.record(1_000, T, None, None, event.clone()).expect("record");
        let e = &log.entries_from(seq)[0];
        let rec = open_entry(c.as_ref(), e).expect("open");
        let line = json_line(e, &rec, &|_| None, SubjectExport::Resolved);
        let frame = syslog_frame(&rec, &line, "host", 1);
        let msg = frame.split_once(' ').expect("an octet-counted frame").1;
        assert!(msg.starts_with(severity), "{event:?} went to syslog as {msg}, not with the priority {severity}");
    }
}

#[test]
fn an_exported_audit_stream_lets_the_receiver_detect_a_gap() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    for i in 0..3 {
        log.record(1_700_000_000_000 + i, T, Some(alice()), Some(7), AuditEvent::auth_failed("basic", "line\nbreak \"quoted\"")).expect("r");
    }
    let resolve = |p| log.resolve(p).map(|(i, s)| (i.to_string(), s.to_string()));
    let lines: Vec<String> = log
        .entries_from(0)
        .iter()
        .map(|e| json_line(e, &engram_audit::open_entry(c.as_ref(), e).expect("open"), &resolve, SubjectExport::Resolved))
        .collect();
    for (i, l) in lines.iter().enumerate() {
        assert!(l.starts_with(&format!("{{\"seq\":{i},\"hash\":\"")), "{l}");
        assert!(l.contains("\"event\":\"auth_failed\""), "{l}");
        assert!(l.contains("\"subject\":\"alice@corp.example\""), "{l}");
        assert!(l.contains("line\\nbreak \\\"quoted\\\""), "escaped: {l}");
        assert!(!l.contains('\n'), "one line per record");
    }
    // A receiver that sees seq 0 then 2 knows it missed 1.
    let seqs: Vec<u64> = [&lines[0], &lines[2]]
        .iter()
        .map(|l| l[7..l.find(',').expect(",")].parse().expect("seq"))
        .collect();
    assert_eq!(seqs, vec![0, 2]);
    // Pseudonymous export names no one.
    let e = &log.entries_from(0)[0];
    let p = json_line(e, &engram_audit::open_entry(c.as_ref(), e).expect("o"), &resolve, SubjectExport::Pseudonymous);
    assert!(!p.contains("alice") && p.contains("\"actor\":\""), "{p}");
    // Syslog: RFC 5424 with octet counting, facility 13, warning for a refusal.
    let rec = engram_audit::open_entry(c.as_ref(), e).expect("o");
    let frame = syslog_frame(&rec, &p, "db-1", 99);
    let (count, msg) = frame.split_once(' ').expect("framed");
    assert_eq!(count.parse::<usize>().expect("count"), msg.len());
    assert!(msg.starts_with("<108>1 2023-11-14T22:13:20.000Z db-1 engram 99 auth_failed - {"), "{msg}");
    assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(rfc3339(951_782_400_123), "2000-02-29T00:00:00.123Z");
}

/// The JSON string `key` holds in `line`, its escapes decoded: what a SIEM
/// that parses the line reads.
fn json_string(line: &str, key: &str) -> String {
    let start = line.find(&format!("\"{key}\":\"")).unwrap_or_else(|| panic!("no {key} in {line}")) + key.len() + 4;
    let mut units: Vec<u16> = Vec::new();
    let mut chars = line[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return String::from_utf16(&units).expect("the escapes decode"),
            '\\' => match chars.next().expect("an escape") {
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    units.push(u16::from_str_radix(&hex, 16).expect("four hex digits"));
                }
                'n' => units.push(u16::from(b'\n')),
                'r' => units.push(u16::from(b'\r')),
                't' => units.push(u16::from(b'\t')),
                c => units.extend(c.encode_utf16(&mut [0; 2]).iter()),
            },
            c => units.extend(c.encode_utf16(&mut [0; 2]).iter()),
        }
    }
    panic!("{key} is not closed in {line}")
}

/// A subject and a resource are the client's text: an identity provider lets
/// its users choose their names, and a denial names what the statement
/// reached. A control character in one is a forged line wherever the export
/// is read — a C1 next line breaks it, a right-to-left override reorders what
/// an analyst reads, an escape sequence rewrites the terminal tailing it. So
/// the export escapes every character the log's escape does, as JSON writes
/// one, and the receiver still reads the text the client sent.
#[test]
fn an_exported_record_escapes_every_control_character_a_client_planted() {
    // NEL (C1), a right-to-left override, the escape sequence that clears a
    // terminal line, DEL, an isolate and the line separator.
    const PLANTED: &str = "a\u{85}b\u{202e}c\u{1b}[2Kd\u{7f}e\u{2066}f\u{2028}g";
    const ESCAPED: &str = "a\\u0085b\\u202ec\\u001b[2Kd\\u007fe\\u2066f\\u2028g";
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let c = cipher(&r);
    let mut log = memory_log(Arc::clone(&c));
    let planted = Actor {
        realm: T,
        issuer: "https://idp.example",
        subject: PLANTED,
    };
    log.record(
        1_000,
        T,
        Some(planted),
        Some(3),
        AuditEvent::denied("READ", SchemaName(PLANTED.into()), digest(1)),
    )
    .expect("record");
    let resolve = |p| log.resolve(p).map(|(i, s)| (i.to_string(), s.to_string()));
    let e = &log.entries_from(0)[0];
    let rec = engram_audit::open_entry(c.as_ref(), e).expect("open");
    let line = json_line(e, &rec, &resolve, SubjectExport::Resolved);
    let frame = syslog_frame(&rec, &line, "db-1", 99);
    for written in [&line, &frame] {
        let raw: Vec<char> = written.chars().filter(|c| engram_observe::is_log_control(*c)).collect();
        assert!(raw.is_empty(), "{raw:?} reached the export unescaped: {written:?}");
    }
    assert!(line.contains(&format!("\"subject\":\"{ESCAPED}\"")), "{line}");
    assert!(line.contains(&format!("\"resource\":\"{ESCAPED}\"")), "{line}");
    assert_eq!(json_string(&line, "subject"), PLANTED, "the receiver reads the subject as it was sent");
    assert_eq!(json_string(&line, "resource"), PLANTED, "and the resource");
}

/// The byte offset of each record in a chain file — the header, then each
/// record's `[seq:8][header:22][len:4][payload][hash:32]` in turn.
fn record_offsets(entries: &[engram_log::Entry]) -> Vec<usize> {
    let mut at = engram_log::WAL_HEADER_LEN;
    entries
        .iter()
        .map(|e| {
            let here = at;
            at += 8 + engram_log::HEADER_LEN + 4 + e.payload.len() + 32;
            here
        })
        .collect()
}

fn durable(wal: &std::path::Path, r: &Arc<KeyRing>, beacons: &std::path::Path) -> Result<AuditLog, AuditError> {
    AuditLog::open(wal, cipher(r), rng(3), Retention::default(), Box::new(FileBeacons::new(beacons)), 100)
}

/// A length field is part of a record too: flipped mid-file so the record
/// seems to run to the end of the file, it must not make the records after it
/// read as one torn tail and vanish.
#[test]
fn a_length_field_flipped_mid_file_is_not_read_as_a_torn_tail() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let dir = Dir::new("plen");
    let other = Dir::new("plen-beacons");
    let wal = dir.0.join("audit.wal");
    let beacons = other.0.join("beacons");
    {
        let mut log = durable(&wal, &r, &beacons).expect("open");
        for i in 0..6 {
            log.record(i, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
        }
    }
    let entries = {
        let (_, entries, _) = engram_log::Wal::open_anchored(&wal).expect("read");
        entries
    };
    let at = record_offsets(&entries)[2] + 8 + engram_log::HEADER_LEN;
    let mut bytes = std::fs::read(&wal).expect("read");
    bytes[at] ^= 0x40; // the high byte of record 2's payload length
    std::fs::write(&wal, &bytes).expect("flip");
    let (v, _) = verify_file(&wal, &FileBeacons::new(&beacons)).expect("verify");
    assert!(matches!(v, ChainVerify::Broken { seq: 2 }), "{v:?}");
    assert_eq!(std::fs::read(&wal).expect("read"), bytes, "the verifier changed the file");
    assert!(
        matches!(durable(&wal, &r, &beacons), Err(AuditError::Broken { seq: 2, .. })),
        "a flipped length opened as a torn tail"
    );
    assert_eq!(std::fs::read(&wal).expect("read"), bytes, "the refused open changed the file");
}

/// A crash mid-append leaves the start of one record in the zero-filled space
/// after the last: that is a torn tail, and it is discarded — the record was
/// never acknowledged — while everything before it opens and continues.
#[test]
fn a_torn_final_record_is_recovered() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let dir = Dir::new("torn");
    let other = Dir::new("torn-beacons");
    let wal = dir.0.join("audit.wal");
    let beacons = other.0.join("beacons");
    let last = {
        let mut log = durable(&wal, &r, &beacons).expect("open");
        for i in 0..5 {
            log.record(i, T, Some(alice()), None, AuditEvent::privileged("TRACE")).expect("r");
        }
        log.entries_from(4)[0].clone()
    };
    // The first 60 bytes of record 5: its sequence, a header, a length and
    // the start of a payload. The rest never reached the disk.
    let end = engram_log::Wal::logical_len(&wal).expect("logical length");
    let mut torn = Vec::new();
    torn.extend_from_slice(&5u64.to_be_bytes());
    torn.extend_from_slice(&last.header.encode());
    torn.extend_from_slice(&(last.payload.len() as u32).to_be_bytes());
    torn.extend_from_slice(&last.payload[..26]);
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(&wal).expect("open");
        f.seek(SeekFrom::Start(end)).expect("seek");
        f.write_all(&torn).expect("tear");
    }
    let mut log = durable(&wal, &r, &beacons).expect("a torn final record is recovered");
    assert_eq!(log.len(), 5, "the torn record is gone and nothing before it");
    assert_eq!(log.record(9, T, None, None, AuditEvent::privileged("TRACE")).expect("r"), 5);
    assert!(log.read(4).is_ok() && log.read(5).is_ok());
    drop(log);
    let (v, check) = verify_file(&wal, &FileBeacons::new(&beacons)).expect("verify");
    assert!(matches!(v, ChainVerify::Intact { len: 6, .. }), "{v:?}");
    assert!(
        !matches!(check, BeaconCheck::Truncated { .. } | BeaconCheck::Diverged { .. }),
        "{check:?}"
    );
}

/// A writer with no key cuts the chain and appends a beacon for what is left
/// — the length and head of a chain are public. The beacon does not
/// authenticate under the audit key, and the open refuses it.
#[test]
fn a_forged_beacon_is_refused() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    for (tag, forge) in [
        ("mac", Some("ab".repeat(32))),
        ("bare", None),
    ] {
        let dir = Dir::new(&format!("forged-{tag}"));
        let other = Dir::new(&format!("forged-{tag}-beacons"));
        let wal = dir.0.join("audit.wal");
        let beacons = other.0.join("beacons");
        {
            let mut log = durable(&wal, &r, &beacons).expect("open");
            for i in 0..6 {
                log.record(i, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
            }
            log.beacon().expect("beacon");
        }
        // Cut the last two records, at a record boundary, keylessly.
        let (anchor, entries, mut w) = engram_log::Wal::open_anchored(&wal).expect("read");
        w.rotate(anchor, &entries[..4]).expect("cut");
        drop(w);
        let head: String = entries[3].hash.iter().map(|b| format!("{b:02x}")).collect();
        let line = match &forge {
            Some(mac) => format!("4 {head} {mac}\n"),
            None => format!("4 {head}\n"),
        };
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&beacons).expect("beacons");
            f.write_all(line.as_bytes()).expect("forge");
        }
        match durable(&wal, &r, &beacons) {
            Err(e) => assert!(e.to_string().contains("does not authenticate"), "{tag}: {e}"),
            Ok(_) => panic!("{tag}: the chain opened over a forged beacon"),
        }
    }
}

/// A prefix dropped from the chain file, re-anchored at the hash before it,
/// verifies as a chain and matches its beacon — a prefix of the history is
/// simply gone. Only a rotation drops a prefix, and it records itself in the
/// chain it rotates: a start no rotation record names refuses the open.
#[test]
fn a_prefix_dropped_without_a_rotation_record_is_caught() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let dir = Dir::new("prefix");
    let other = Dir::new("prefix-beacons");
    let wal = dir.0.join("audit.wal");
    let beacons = other.0.join("beacons");
    let mut per_class = BTreeMap::new();
    per_class.insert(EventClass::Session, 1_000);
    let open = || {
        AuditLog::open(
            &wal,
            cipher(&r),
            rng(3),
            Retention {
                default_ms: 10_000_000,
                per_class: per_class.clone(),
            },
            Box::new(FileBeacons::new(&beacons)),
            100,
        )
    };
    {
        let mut log = open().expect("open");
        for i in 0..3 {
            log.record(i, T, None, None, AuditEvent::session_opened(false)).expect("r");
        }
        for i in 0..4 {
            log.record(100 + i, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
        }
        // A rotation that records itself opens again.
        assert_eq!(log.rotate(2_000).expect("rotate"), 3);
        log.beacon().expect("beacon");
    }
    let log = open().expect("a rotated chain that names its rotation opens");
    assert_eq!(log.first_retained(), 3);
    drop(log);

    // Drop one more record, the way a rotation would, with no record of it.
    let (anchor, entries, mut w) = engram_log::Wal::open_anchored(&wal).expect("read");
    assert_eq!(anchor.first_seq, 3);
    w.rotate(
        engram_log::WalAnchor {
            first_seq: 4,
            prev_hash: entries[0].hash,
        },
        &entries[1..],
    )
    .expect("drop a prefix");
    drop(w);
    // Neither the chain nor its beacon can tell.
    let (v, check) = verify_file(&wal, &FileBeacons::new(&beacons)).expect("verify");
    assert!(matches!(v, ChainVerify::Intact { .. }), "{v:?}");
    assert_eq!(check, BeaconCheck::Consistent);
    match open() {
        Err(e) => assert!(
            matches!(e, AuditError::Unanchored { first_seq: 4 }),
            "refused, but not for its start: {e}"
        ),
        Ok(_) => panic!("opened a chain whose prefix was dropped with no rotation record"),
    }
}

/// Beacons at the chain's creation, on the clock while it advances — never
/// while it is quiet — and at a clean shutdown, all keyed.
#[test]
fn a_chain_is_beaconed_at_creation_on_the_clock_and_at_shutdown() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let dir = Dir::new("cadence");
    let other = Dir::new("cadence-beacons");
    let wal = dir.0.join("audit.wal");
    let beacons = other.0.join("beacons");
    let mut log = durable(&wal, &r, &beacons).expect("open");
    let created = FileBeacons::new(&beacons).latest().expect("read").expect("a beacon at creation");
    assert_eq!(created.len, 0);
    assert!(created.mac.is_some(), "the creation beacon is keyed");

    for i in 0..3 {
        log.record(i, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
    }
    assert_eq!(log.tick(1_000).expect("tick"), None, "the first tick starts the clock");
    assert_eq!(log.tick(60_999).expect("tick"), None, "not a minute yet");
    let b = log.tick(61_000).expect("tick").expect("a minute, and the chain advanced");
    assert_eq!(b.len, 3);
    assert_eq!(log.tick(121_000).expect("tick"), None, "a quiet chain is not beaconed again");
    log.record(4, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
    assert_eq!(log.tick(150_000).expect("tick"), None, "the clock came due at 121 s, not at the record");
    assert_eq!(log.tick(181_000).expect("tick").expect("due, and advanced").len, 4);

    log.record(5, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
    assert_eq!(log.beacon_if_advanced().expect("shutdown").expect("advanced").len, 5);
    assert_eq!(log.beacon_if_advanced().expect("shutdown"), None);
    drop(log);
    assert_eq!(FileBeacons::new(&beacons).latest().expect("read").expect("b").len, 5);
    assert!(durable(&wal, &r, &beacons).is_ok());
}

/// Every beacon the log publishes is counted, each one fsync of the beacon
/// file: a new chain's, the sync's after every `beacon_every` records, the
/// clock's and the stop's. A server reads the count for the syncs the trail
/// pays beside its chain's (`engram_audit_beacons_total`).
#[test]
fn every_beacon_the_log_publishes_is_counted() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let dir = Dir::new("counted");
    let other = Dir::new("counted-beacons");
    let wal = dir.0.join("audit.wal");
    let beacons = other.0.join("beacons");
    let lines = || std::fs::read_to_string(&beacons).expect("the beacon file").lines().count() as u64;
    let mut log = AuditLog::open(&wal, cipher(&r), rng(3), Retention::default(), Box::new(FileBeacons::new(&beacons)), 2)
        .expect("open");
    assert_eq!(log.beacons_published(), 1, "a new chain's beacon");
    for i in 0..5 {
        log.record(i, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
    }
    assert_eq!(log.beacons_published(), 3, "the syncs after the second and the fourth record");
    assert_eq!(log.tick(1_000).expect("tick"), None, "the first tick starts the clock");
    assert!(log.tick(61_000).expect("tick").is_some(), "the fifth record, beaconed by the clock");
    assert_eq!(log.beacons_published(), 4);
    log.record(5, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
    assert!(log.beacon_if_advanced().expect("the stop").is_some());
    assert_eq!(log.beacons_published(), 5);
    assert_eq!(log.beacon_if_advanced().expect("the stop"), None, "nothing to attest, so nothing published");
    assert_eq!(log.beacons_published(), lines(), "one line, and one fsync, of the beacon file for each");
    drop(log);
    let log = durable(&wal, &r, &beacons).expect("open again");
    assert_eq!(log.beacons_published(), 0, "a chain opened with its beacon publishes none at its opening");
}

/// The beacon file only grows, so its latest line is read from its end: past
/// a line a crash tore, and across a window boundary.
#[test]
fn the_latest_beacon_is_read_from_the_end_of_a_long_file_past_a_torn_line() {
    let dir = Dir::new("long-beacons");
    let path = dir.0.join("beacons");
    let head = "cd".repeat(32);
    let mac = "ef".repeat(32);
    let mut text = String::new();
    for len in 0..300u64 {
        text.push_str(&format!("{len} {head} {mac}\n"));
    }
    text.push_str("300 cdcdcd"); // a publish a crash tore
    std::fs::write(&path, &text).expect("write");
    let mut b = FileBeacons::new(&path);
    let latest = b.latest().expect("read").expect("a beacon");
    assert_eq!((latest.len, latest.head, latest.mac), (299, [0xcd; 32], Some([0xef; 32])));
    // The next publish closes the torn line off instead of continuing it.
    b.publish(engram_audit::Beacon { len: 301, head: [1; 32], mac: Some([2; 32]) }).expect("publish");
    assert_eq!(b.latest().expect("read").expect("b").len, 301);
    assert!(std::fs::read_to_string(&path).expect("read").contains("300 cdcdcd\n301 "));
    // One line longer than the first window read.
    let long = format!("{} {head} {mac}\n", "9".repeat(5000));
    std::fs::write(&path, format!("{text}\n{long}")).expect("write");
    assert!(matches!(b.latest(), Err(AuditError::BeaconUnreadable(_))), "a complete line that is not a beacon refuses");
}

/// One bit of the LAST record, flipped after it was acknowledged. The record
/// is complete, written to its last byte — a crash leaves a torn record's
/// unwritten end as zero-fill — so it is damage, not a tear: the open refuses
/// and changes no byte, rather than discarding the record and opening over
/// what is left of the chain.
#[test]
fn a_bit_flip_in_the_last_record_refuses_the_open_and_changes_no_byte() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let dir = Dir::new("last-flip");
    let other = Dir::new("last-flip-beacons");
    let wal = dir.0.join("audit.wal");
    let beacons = other.0.join("beacons");
    {
        let mut log = durable(&wal, &r, &beacons).expect("open");
        for i in 0..6 {
            log.record(i, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
        }
    }
    let entries = engram_log::Wal::scan_file(&wal).expect("read").entries;
    assert_eq!(entries.len(), 6);
    let at = record_offsets(&entries)[5] + 8 + engram_log::HEADER_LEN + 4 + 7;
    let mut bytes = std::fs::read(&wal).expect("read");
    bytes[at] ^= 0x01;
    std::fs::write(&wal, &bytes).expect("flip");
    match durable(&wal, &r, &beacons) {
        Err(AuditError::Broken { seq: 5, .. }) => {}
        Err(e) => panic!("refused, but not as broken at record 5: {e}"),
        Ok(log) => panic!("opened over a damaged last record, keeping {} of 6", log.len()),
    }
    assert_eq!(std::fs::read(&wal).expect("read"), bytes, "the refused open changed the file");
}

/// A chain of six records, beaconed at its creation, at three and at six;
/// returns the beacon file's lines.
fn beaconed_at_three_and_six(wal: &std::path::Path, r: &Arc<KeyRing>, beacons: &std::path::Path) -> Vec<String> {
    let mut log = durable(wal, r, beacons).expect("open");
    for i in 0..6 {
        log.record(i, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
        if i == 2 || i == 5 {
            log.beacon().expect("beacon");
        }
    }
    drop(log);
    let lines: Vec<String> = std::fs::read_to_string(beacons)
        .expect("read")
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(lines.len(), 3, "created, at 3, at 6: {lines:?}");
    lines
}

/// Cut the chain file to its first `keep` records, at a record boundary,
/// keylessly.
fn cut_to(wal: &std::path::Path, keep: usize) {
    let (anchor, entries, mut w) = engram_log::Wal::open_anchored(wal).expect("read");
    w.rotate(anchor, &entries[..keep]).expect("cut");
}

/// A writer with no key cannot forge a beacon, but every beacon the server
/// ever published still authenticates. Put an older one back at the end of
/// the file, cut the chain to match it, and the last line attests the cut
/// chain. Beacons are only ever published in order, so a file whose last
/// beacon attests less than one before it was rolled back: the open refuses
/// it, and so does the keyless verifier. At the extreme the creation beacon
/// is put back and the whole history emptied or deleted, and a fresh chain
/// would start over it. A quarantine resumes above every beacon, so no
/// attested sequence number is used twice — of a deleted chain too, which
/// leaves nothing to set aside.
#[test]
fn an_older_beacon_put_back_at_the_end_of_the_beacon_file_is_refused() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    for (tag, keep, line) in [("earlier", Some(3), 1), ("creation", Some(0), 0), ("deleted", None, 0)] {
        let dir = Dir::new(&format!("rewind-{tag}"));
        let other = Dir::new(&format!("rewind-{tag}-beacons"));
        let wal = dir.0.join("audit.wal");
        let beacons = other.0.join("beacons");
        let lines = beaconed_at_three_and_six(&wal, &r, &beacons);
        let six = FileBeacons::new(&beacons).latest().expect("read").expect("the beacon at six");
        assert_eq!(six.len, 6, "{tag}");
        match keep {
            Some(keep) => cut_to(&wal, keep),
            None => std::fs::remove_file(&wal).expect("delete the chain"),
        }
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&beacons).expect("beacons");
            writeln!(f, "{}", lines[line]).expect("put an older beacon back");
        }
        let chain = std::fs::read(&wal).ok();
        match durable(&wal, &r, &beacons) {
            Err(e) => assert!(
                matches!(e, AuditError::Beacon(BeaconCheck::Rewound { highest: 6, .. })),
                "{tag}: refused, but not as a rolled-back beacon file: {e}"
            ),
            Ok(log) => panic!("{tag}: opened over a rolled-back beacon file, at {} entries", log.len()),
        }
        assert_eq!(std::fs::read(&wal).ok(), chain, "{tag}: the refused open changed the chain");
        let (_, check) = verify_file(&wal, &FileBeacons::new(&beacons)).expect("verify");
        assert!(
            matches!(check, BeaconCheck::Rewound { highest: 6, .. }),
            "{tag}: the keyless verifier missed the rollback: {check:?}"
        );
        let (log, q) = AuditLog::quarantine(
            &wal,
            cipher(&r),
            rng(3),
            Retention::default(),
            Box::new(FileBeacons::new(&beacons)),
            100,
            9_000,
            0,
        )
        .expect("quarantine");
        assert_eq!(q.moved_to.is_none(), keep.is_none(), "{tag}: what was set aside: {:?}", q.moved_to);
        assert!(q.resumes_at >= 6, "{tag}: the new chain reuses attested sequence numbers from {}", q.resumes_at);
        if keep.is_none() {
            // Nothing of the chain is left to continue from but what the
            // highest authentic beacon attests of it.
            assert_eq!(q.last_good_hash, six.head, "{tag}: the new chain does not continue from the beacon at six");
        }
        assert!(log.len() > 6, "{tag}: {}", log.len());
        drop(log);
        assert!(durable(&wal, &r, &beacons).is_ok(), "{tag}: the quarantined trail does not open");
    }
}

/// Beacons that put a chain where a missing one was as their latest is read:
/// after the quarantine judged the chain missing, and before it publishes
/// the new one. Another writer's chain, which the quarantine never looked at.
struct AChainAppears {
    inner: FileBeacons,
    wal: PathBuf,
    bytes: Vec<u8>,
}

impl BeaconStore for AChainAppears {
    fn publish(&mut self, b: Beacon) -> Result<(), AuditError> {
        self.inner.publish(b)
    }
    fn latest(&self) -> Result<Option<Beacon>, AuditError> {
        if !self.wal.exists() {
            std::fs::write(&self.wal, &self.bytes).expect("a chain appears");
        }
        self.inner.latest()
    }
    fn each(&self, each: &mut dyn FnMut(&Beacon)) -> Result<(), AuditError> {
        self.inner.each(each)
    }
    fn set_aside(&mut self, suffix: &str) -> Result<Option<String>, AuditError> {
        self.inner.set_aside(suffix)
    }
}

/// A quarantine of a missing chain takes the name only while it is free: a
/// chain that appears there after the quarantine judged it missing is not one
/// it looked at, so the quarantine is refused, naming it, and that chain is
/// left byte for byte — never replaced — with nothing staged beside it and
/// the beacons as they were.
#[test]
fn a_chain_that_appears_while_a_missing_chain_is_quarantined_is_refused_and_kept() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let dir = Dir::new("appears");
    let other = Dir::new("appears-beacons");
    let wal = dir.0.join("audit.wal");
    let beacons = other.0.join("beacons");
    beaconed_at_three_and_six(&wal, &r, &beacons);
    let theirs = std::fs::read(&wal).expect("the chain");
    std::fs::remove_file(&wal).expect("delete the chain");
    let before = std::fs::read(&beacons).expect("the beacons");
    let store = AChainAppears {
        inner: FileBeacons::new(&beacons),
        wal: wal.clone(),
        bytes: theirs.clone(),
    };
    match AuditLog::quarantine(&wal, cipher(&r), rng(3), Retention::default(), Box::new(store), 100, 9_000, 0) {
        Err(AuditError::Io(e)) => assert!(e.contains("appeared"), "refused, but not naming the chain that appeared: {e}"),
        Err(e) => panic!("refused, but not naming the chain that appeared: {e}"),
        Ok(_) => panic!("quarantined over a chain that appeared after it was judged missing"),
    }
    assert_eq!(std::fs::read(&wal).expect("the chain that appeared"), theirs, "the quarantine replaced it");
    assert!(!wal.with_file_name("audit.wal.quarantine").exists(), "the staged chain was left behind");
    assert_eq!(std::fs::read(&beacons).expect("the beacons"), before, "the refused quarantine changed the beacons");
}

/// A chain file in a directory that is not there is not a chain deleted from
/// it: the verifier and the quarantine refuse it, naming the directory,
/// rather than judging an empty chain against the beacons as one cut to
/// nothing — a mistyped path is not tampering.
#[test]
fn a_chain_in_a_directory_that_is_not_there_is_refused_rather_than_called_missing() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let dir = Dir::new("nowhere");
    let other = Dir::new("nowhere-beacons");
    let beacons = other.0.join("beacons");
    beaconed_at_three_and_six(&dir.0.join("audit.wal"), &r, &beacons);
    let nowhere = dir.0.join("no").join("such").join("audit.wal");
    match verify_file(&nowhere, &FileBeacons::new(&beacons)) {
        Err(AuditError::Io(e)) => assert!(e.contains("not a directory"), "{e}"),
        other => panic!("verified a chain in a directory that is not there: {other:?}"),
    }
    let before = std::fs::read(&beacons).expect("the beacons");
    match AuditLog::quarantine(&nowhere, cipher(&r), rng(3), Retention::default(), Box::new(FileBeacons::new(&beacons)), 100, 9_000, 0) {
        Err(AuditError::Io(e)) => assert!(e.contains("not a directory"), "{e}"),
        Err(e) => panic!("refused, but not naming the directory: {e}"),
        Ok(_) => panic!("quarantined a chain in a directory that is not there"),
    }
    assert_eq!(std::fs::read(&beacons).expect("the beacons"), before, "the refused quarantine changed the beacons");
}

/// What the beacons cannot see, pinned so the book's account of it stays
/// true: a writer who can cut the beacon FILE back to an earlier beacon, and
/// the chain to match, leaves a pair that stands — every line left is
/// authentic, and the last of them attests the chain. That is why the beacon
/// file belongs where the chain's writer cannot write at all (another host,
/// or storage that only appends), not merely on another filesystem.
#[test]
fn a_beacon_file_cut_back_with_its_chain_goes_unseen() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let dir = Dir::new("cut-back");
    let other = Dir::new("cut-back-beacons");
    let wal = dir.0.join("audit.wal");
    let beacons = other.0.join("beacons");
    let lines = beaconed_at_three_and_six(&wal, &r, &beacons);
    cut_to(&wal, 3);
    std::fs::write(&beacons, format!("{}\n{}\n", lines[0], lines[1])).expect("cut the beacons back");
    let log = durable(&wal, &r, &beacons).expect("the cut-back pair stands");
    assert_eq!(log.len(), 3);
}

/// A refused TLS connection names why (the remediation plan's audit
/// follow-ups): the handshake refused, or a client chain that admits no
/// connection after it — expired, revoked, unreadable — and whether it
/// resumed a TLS session, in the server's words, as tag 32, and round-trips
/// through the chain and the export. Its record once said only that a
/// connection was refused, and the cause was on the log line alone. One
/// naming no cause is written exactly as earlier builds wrote it, and a cause
/// of nothing in tag 32 is one no build writes.
#[test]
fn a_refused_tls_connection_names_its_cause_and_one_naming_none_is_written_as_before() {
    const CAUSE: &str = "a resumed TLS session whose client chain has expired";
    let table = Arc::new(MemoryKeyTable::new());
    let c = cipher(&ring(&table));
    let mut log = memory_log(Arc::clone(&c));
    let named = log.record(1, Realm(0), None, Some(1), AuditEvent::tls_refused_because(CAUSE)).expect("a refusal");
    let bare = log.record(2, Realm(0), None, Some(2), AuditEvent::tls_refused()).expect("a refusal");
    assert_eq!(
        log.read(named).expect("opens").event,
        AuditEvent::TlsRefused { cause: Some(CAUSE.into()) },
        "the refusal's cause did not round-trip through the chain"
    );
    assert_eq!(log.read(bare).expect("opens").event, AuditEvent::tls_refused());
    let resolve = |p| log.resolve(p).map(|(i, s)| (i.to_string(), s.to_string()));
    let line = |seq: u64| {
        let e = &log.entries_from(seq)[0];
        json_line(e, &engram_audit::open_entry(c.as_ref(), e).expect("open"), &resolve, SubjectExport::Resolved)
    };
    let l = line(named);
    assert!(l.contains("\"event\":\"tls_refused\"") && l.contains(&format!("\"cause\":\"{CAUSE}\"")), "{l}");
    assert!(!line(bare).contains("\"cause\""), "a refusal naming no cause exports one: {}", line(bare));

    // The bytes: none is tag 5, as before; a cause is tag 32, its words
    // after it.
    let record = |event| engram_audit::AuditRecord {
        at_ms: 1,
        realm: Realm(0),
        actor: None,
        connection: None,
        count: 1,
        dropped: None,
        event,
    };
    assert_eq!(record(AuditEvent::tls_refused()).encode()[15..], [5u8], "as before");
    let r = record(AuditEvent::tls_refused_because(CAUSE));
    let bytes = r.encode();
    assert_eq!(bytes[15], 32, "{r:?}");
    assert_eq!(engram_audit::AuditRecord::decode(&bytes).as_ref(), Some(&r), "{r:?}");
    let mut forged = record(AuditEvent::tls_refused()).encode();
    forged[15] = 32;
    forged.extend_from_slice(&[0; 4]);
    assert_eq!(engram_audit::AuditRecord::decode(&forged), None, "a refusal naming an empty cause in tag 32 decoded");
}

/// A DDL record names what a statement on keys, a namespace, an
/// organisation's binding or a column acted on (the remediation plan's audit
/// follow-ups) — the realm, the graph, the organisation and its issuer, the
/// column key and the property — as tag 33, tag 28's fields and these after
/// them, and round-trips through the chain and the export. Those statements'
/// records once named no target at all, and `CREATE NAMESPACE` and an
/// organisation bound at once had no other record beside theirs. A target
/// naming only what tag 28 names is written as tag 28, as before; a record in
/// tag 33 naming none of these is one no build writes; and none of the names
/// reaches the chain in the clear.
#[test]
fn a_ddl_record_names_the_graph_organisation_column_key_and_property_it_acted_on() {
    use engram_audit::DdlTarget;
    use engram_key::Namespace;
    let table = Arc::new(MemoryKeyTable::new());
    let c = cipher(&ring(&table));
    let mut log = memory_log(Arc::clone(&c));
    let targets = [
        ("CREATE NAMESPACE", DdlTarget::graph(T, Namespace(1))),
        ("BIND ORG", DdlTarget::organisation("acme-org", "https://idp.example", Some(Realm(8)))),
        ("UNBIND ORG", DdlTarget::organisation("acme-org", "", None)),
        ("ROTATE COLUMN KEY", DdlTarget::graph(T, Namespace(1)).column_key("hr-key")),
        (
            "ALTER PROPERTY ENCRYPT",
            DdlTarget::graph(T, Namespace(1)).property("salary-prop").column_key("hr-key"),
        ),
        ("DROP REALM", DdlTarget::realm(T)),
    ];
    let seqs: Vec<u64> = targets
        .iter()
        .enumerate()
        .map(|(i, (word, t))| {
            log.record(10 + i as u64, T, None, None, AuditEvent::ddl_on(word, digest(i as u8), t.clone()))
                .expect("a DDL record")
        })
        .collect();
    for ((word, t), seq) in targets.iter().zip(&seqs) {
        let AuditEvent::Ddl { target: Some(back), .. } = log.read(*seq).expect("opens").event else {
            panic!("{word}'s record names no target");
        };
        assert_eq!(*back, *t, "{word}'s target did not round-trip through the chain");
    }
    for e in log.entries_from(0) {
        for needle in [&b"acme-org"[..], b"hr-key", b"salary-prop", b"idp.example"] {
            assert!(
                !e.payload.windows(needle.len()).any(|w| w == needle),
                "seq {} carries {:?} in plaintext",
                e.seq,
                String::from_utf8_lossy(needle)
            );
        }
    }

    // The export names each where there is one: the realm acted on apart
    // from the realm the record is filed under.
    let resolve = |p| log.resolve(p).map(|(i, s)| (i.to_string(), s.to_string()));
    let line = |seq: u64| {
        let e = &log.entries_from(seq)[0];
        json_line(e, &engram_audit::open_entry(c.as_ref(), e).expect("open"), &resolve, SubjectExport::Resolved)
    };
    let expected: [&[&str]; 6] = [
        &["\"target_realm\":7,", "\"namespace\":1"],
        &["\"target_realm\":8", "\"organisation\":\"acme-org\"", "\"org_issuer\":\"https://idp.example\""],
        &["\"organisation\":\"acme-org\""],
        &["\"target_realm\":7,", "\"namespace\":1,", "\"column_key\":\"hr-key\""],
        &["\"column_key\":\"hr-key\"", "\"property\":\"salary-prop\""],
        &["\"target_realm\":7"],
    ];
    for (seq, fields) in seqs.iter().zip(expected) {
        let l = line(*seq);
        for field in fields {
            assert!(l.contains(field), "no {field} in {l}");
        }
    }
    let unbound = line(seqs[2]);
    assert!(!unbound.contains("\"org_issuer\"") && !unbound.contains("\"target_realm\""), "{unbound}");
    assert!(!line(seqs[5]).contains("\"namespace\""), "a statement on a realm names a namespace: {}", line(seqs[5]));

    // The bytes: tag 33 for these, tag 28 for a target naming none of them.
    let record = |event| engram_audit::AuditRecord {
        at_ms: 1,
        realm: T,
        actor: None,
        connection: None,
        count: 1,
        dropped: None,
        event,
    };
    for (word, t) in &targets {
        let r = record(AuditEvent::ddl_on(word, digest(9), t.clone()));
        let bytes = r.encode();
        assert_eq!(bytes[15], 33, "{word}: {r:?}");
        assert_eq!(engram_audit::AuditRecord::decode(&bytes).as_ref(), Some(&r), "{word}: {r:?}");
    }
    let role_only = record(AuditEvent::ddl_on("CREATE ROLE", digest(4), DdlTarget::role("analysts", None)));
    let mut forged = role_only.encode();
    assert_eq!(forged[15], 28, "a role's target is written as before");
    forged[15] = 33;
    forged.extend_from_slice(&[0; 6]);
    assert_eq!(engram_audit::AuditRecord::decode(&forged), None, "a tag 33 record naming none of its own fields decoded");
}

/// A source is personal data (remediation plan M31), erased as the subject
/// the table resolves its pseudonym as — `ERASE SUBJECT 'address@source'` —
/// wherever the trail holds it: as a failed login named it before any realm
/// was known, and as a tenant's session named it under the tenant's realm,
/// an IPv4 address and its IPv4-mapped form alike. The table held parties
/// that no erasure reached. Each erasure is recorded under the realm of the
/// pseudonym it unlinked, another address is left as it was, and the
/// address's next connection is named afresh.
#[test]
fn an_erasure_of_a_source_unlinks_its_address_in_every_realm() {
    let table = Arc::new(MemoryKeyTable::new());
    let c = cipher(&ring(&table));
    let mut log = memory_log(Arc::clone(&c));
    let failed = |address: &str| {
        AuditEvent::auth_failed("basic", "the credentials did not verify")
            .naming(Some(Party::source(address)), Some(Party::claimed("local", "mallory")))
    };
    let before_login = log.record(1_000, Realm(0), None, Some(1), failed("::ffff:203.0.113.9")).expect("record");
    let tenants = log.record(1_001, T, None, Some(2), failed("203.0.113.9")).expect("record");
    let elsewhere = log.record(1_002, Realm(0), None, Some(3), failed("198.51.100.1")).expect("record");
    let source = |log: &AuditLog, seq: u64| {
        log.read(seq).expect("opens").event.source().and_then(Party::pseudonym).expect("a pseudonymous source")
    };
    let (pre, tenant, other) = (source(&log, before_login), source(&log, tenants), source(&log, elsewhere));
    assert_ne!(pre, tenant, "the control: the address has a pseudonym in each realm");
    assert_eq!(log.resolve(tenant), Some((SOURCE_ISSUER, "203.0.113.9")), "the control");

    let erased = log.erase_subject_everywhere(SOURCE_ISSUER, "203.0.113.9", 2_000).expect("erase");
    let unlinked: BTreeMap<engram_audit::Pseudonym, Realm> = erased.iter().map(|(r, p)| (*p, *r)).collect();
    assert_eq!(
        unlinked,
        [(pre, Realm(0)), (tenant, T)].into_iter().collect::<BTreeMap<_, _>>(),
        "the erasure of a source did not unlink its address in every realm"
    );
    assert_eq!(log.resolve(pre), None, "an erased source still resolves before any login");
    assert_eq!(log.resolve(tenant), None, "an erased source still resolves under the tenant's realm");
    assert_eq!(log.resolve(other), Some((SOURCE_ISSUER, "198.51.100.1")), "another address was erased");
    let recorded: Vec<(Realm, AuditEvent)> = log
        .entries_from(elsewhere + 1)
        .iter()
        .map(|e| {
            let r = engram_audit::open_entry(c.as_ref(), e).expect("open");
            (r.realm, r.event)
        })
        .collect();
    for (realm, p) in [(Realm(0), pre), (T, tenant)] {
        assert!(
            recorded.contains(&(realm, AuditEvent::Erased { pseudonym: p })),
            "the erasure is not recorded under realm {}: {recorded:?}",
            realm.0
        );
    }

    let again = log
        .record(
            3_000,
            Realm(0),
            None,
            Some(4),
            AuditEvent::session_opened_from(false, "socket").naming(Some(Party::source("203.0.113.9")), None),
        )
        .expect("record");
    let fresh = source(&log, again);
    assert_ne!(fresh, pre, "the erased address's next connection carries its erased pseudonym");
    assert_eq!(
        log.erase_subject_everywhere(SOURCE_ISSUER, "::ffff:203.0.113.9", 4_000).expect("erase"),
        vec![(Realm(0), fresh)],
        "the address named by its IPv4-mapped form was not erased"
    );
}

/// The realms a legal hold keeps whose records may name a subject, which an
/// erasure waits for (the owner's decision of 2026-10-17): the held realms
/// its erasure would unlink a pseudonym in — its own, a claim made in its
/// name, an address in either of its forms — whether the trail holds them
/// or its caller does; and every held realm for a subject that acts under a
/// pseudonym of the system realm's, which any realm's records may carry. A
/// hold on a realm whose records do not name the subject is not among them,
/// and the question mints nothing.
#[test]
fn the_holds_that_keep_a_subjects_records_are_the_held_realms_its_erasure_reaches() {
    let table = Arc::new(MemoryKeyTable::new());
    let c = cipher(&ring(&table));
    let mut log = memory_log(Arc::clone(&c)).with_holds([Realm(9)]);
    let alice = Actor {
        realm: T,
        issuer: "local",
        subject: "alice",
    };
    log.record(1, T, Some(alice), None, AuditEvent::auth_succeeded("basic")).expect("alice");
    let claimed = AuditEvent::auth_failed("basic", "the credentials did not verify")
        .naming(Some(Party::source("203.0.113.9")), Some(Party::claimed("local", "bob")));
    log.record(2, Realm(0), None, Some(1), claimed).expect("a claim of bob's");
    let opened =
        AuditEvent::session_opened_from(false, "socket").naming(Some(Party::source("::ffff:198.51.100.4")), None);
    log.record(3, Realm(9), None, Some(2), opened).expect("a session from an address");
    // Eve acts in realm 4, which she does not belong to: under the system
    // realm's pseudonym.
    let eve = Actor {
        realm: Realm(0),
        issuer: "local",
        subject: "eve",
    };
    log.record(4, Realm(4), Some(eve), None, AuditEvent::denied("READ", SchemaName("realm 4".into()), StatementDigest([4; 32])))
        .expect("eve refused");
    let held = |realms: &[Realm]| realms.iter().copied().collect::<std::collections::BTreeSet<Realm>>();
    let (changes, parties) = (log.subjects_changes(), log.party_changes());

    assert_eq!(log.held_naming("local", "alice", &held(&[])), Vec::<Realm>::new(), "realm 7 is held by nobody");
    assert_eq!(log.held_naming("local", "alice", &held(&[T])), vec![T], "her own pseudonym, held by the caller");
    assert_eq!(log.held_naming("local", "bob", &held(&[Realm(0)])), vec![Realm(0)], "a claim made in his name");
    assert_eq!(
        log.held_naming(SOURCE_ISSUER, "198.51.100.4", &held(&[])),
        vec![Realm(9)],
        "an address named in its IPv4-mapped form, under the trail's own hold"
    );
    assert_eq!(
        log.held_naming(SOURCE_ISSUER, "203.0.113.9", &held(&[Realm(0), T])),
        vec![Realm(0)],
        "an address is held where it was named, and nowhere else"
    );
    assert_eq!(
        log.held_naming("local", "carol", &held(&[Realm(0), T, Realm(77)])),
        Vec::<Realm>::new(),
        "a subject no record names"
    );
    assert_eq!(
        log.held_naming("local", "eve", &held(&[T])),
        vec![T, Realm(9)],
        "one acting under the system realm's pseudonym, under every hold"
    );
    assert_eq!((log.subjects_changes(), log.party_changes()), (changes, parties), "asking minted something");

    // What the question names is what the erasure unlinks, held.
    let every = held(&[Realm(0), T, Realm(9)]);
    for (issuer, subject) in [("local", "alice"), ("local", "bob"), (SOURCE_ISSUER, "198.51.100.4"), (SOURCE_ISSUER, "203.0.113.9")] {
        let asked = held(&log.held_naming(issuer, subject, &every));
        let erased = log.erase_subject_everywhere(issuer, subject, 10).expect("erase");
        let reached = held(&erased.iter().map(|(r, _)| *r).filter(|r| every.contains(r)).collect::<Vec<_>>());
        assert_eq!(asked, reached, "{subject}@{issuer}: the holds asked are not where its erasure reached");
        assert!(!asked.is_empty(), "the control: {subject}@{issuer} is named under a hold");
        assert_eq!(log.held_naming(issuer, subject, &every), Vec::<Realm>::new(), "{subject}@{issuer} is erased");
    }
}

/// A log of `n` records in realm 7, each past its retention once a second has
/// gone by, and what each takes of the chain's file.
fn expired_log(n: u64) -> (AuditLog, u64) {
    let table = Arc::new(MemoryKeyTable::new());
    let mut log = AuditLog::in_memory(
        cipher(&ring(&table)),
        rng(3),
        Retention {
            default_ms: 1_000,
            per_class: BTreeMap::new(),
        },
        Box::new(MemoryBeacons::default()),
        1_000,
    );
    for i in 0..n {
        log.record(i, T, None, Some(i), AuditEvent::tls_refused()).expect("r");
    }
    let each = stored_bytes(&log.entries_from(0)[0]);
    assert!(log.entries_from(0).iter().all(|e| stored_bytes(e) == each), "the fixture: records of one size");
    (log, each)
}

/// AT THE BOUND THE OLDEST UNSENT GO, AND THE CHAIN NAMES THEM (ledger
/// L-2766): the first target has been sent two of ten records past their
/// retention, the second all, and four may wait. Four stay; records 2 to 5
/// go, named for the first target alone in a record written before the
/// rotation's own.
#[test]
fn at_the_bound_the_oldest_unsent_records_go_and_the_chain_names_them() {
    let (mut log, each) = expired_log(10);
    let done = log.rotate_exported(50_000, &[2, 10], 4 * each).expect("rotate");
    assert_eq!(
        (done.dropped, log.first_retained(), done.unsent_bytes),
        (6, 6, 4 * each),
        "the bound does not hold: {done:?}"
    );
    assert_eq!(done.lost, [(0, 2, 6)], "what went unsent, and for whom");
    assert_eq!(done.unattested, None);
    let events: Vec<AuditEvent> = (10..log.len()).map(|s| log.read(s).expect("opens").event).collect();
    assert_eq!(
        events,
        [
            AuditEvent::ExportLost {
                target: 0,
                from: 2,
                below: 6,
            },
            AuditEvent::Rotated { below: 6 },
        ],
        "the chain does not name what went unsent"
    );
    assert!(matches!(log.verify(), ChainVerify::Intact { .. }));
}

/// Within the bound nothing unsent goes, and what every target was sent does.
#[test]
fn within_the_bound_a_rotation_stops_at_the_first_unsent_record() {
    let (mut log, each) = expired_log(10);
    let done = log.rotate_exported(50_000, &[8, 3], 7 * each).expect("rotate");
    assert_eq!((done.dropped, log.first_retained()), (3, 3), "rotated past what an export was not sent: {done:?}");
    assert_eq!((done.lost, done.unsent_bytes), (Vec::new(), 7 * each));
    let done = log.rotate_exported(50_001, &[10, 10], 7 * each).expect("rotate");
    assert_eq!((done.dropped, done.lost, done.unsent_bytes), (7, Vec::new(), 0), "sent, they go");
}

/// UNDER A LEGAL HOLD NOTHING GOES, sent or not, and not at the bound: it is
/// passed, and the rotation says by how much. Released, the bound holds.
#[test]
fn a_legal_hold_keeps_unsent_records_past_the_bound() {
    let (mut log, each) = expired_log(10);
    log.legal_hold(T, true, 20_000).expect("hold");
    let len = log.len();
    // The hold's own record is not past its retention.
    let done = log.rotate_exported(20_500, &[2], 4 * each).expect("rotate");
    assert_eq!((done.dropped, log.first_retained()), (0, 0), "a held record went at the bound");
    assert_eq!((done.unsent_bytes, done.lost), (8 * each, Vec::new()), "how far past the bound");
    assert_eq!(log.len(), len, "nothing went, so nothing is recorded");
    log.legal_hold(T, false, 20_600).expect("lift");
    let done = log.rotate_exported(20_700, &[2], 4 * each).expect("rotate");
    assert_eq!((done.dropped, done.lost), (6, vec![(0, 2, 6)]), "released, the bound holds");
}

/// What an export was not sent is a record of the trail's own: the target by
/// its place, and the records. It round-trips, and syslog says it as a
/// warning. One that names none is one no build writes.
#[test]
fn an_export_lost_record_names_its_target_and_its_range() {
    use engram_audit::open_entry;
    let table = Arc::new(MemoryKeyTable::new());
    let c = cipher(&ring(&table));
    let mut log = memory_log(Arc::clone(&c));
    let lost = AuditEvent::ExportLost {
        target: 1,
        from: 40,
        below: 52,
    };
    assert_eq!((lost.class(), lost.name()), (EventClass::Privileged, "export_lost"));
    let seq = log.record(1_000, T, None, None, lost.clone()).expect("recorded");
    assert_eq!(log.read(seq).expect("opens").event, lost);
    let e = &log.entries_from(seq)[0];
    let rec = open_entry(c.as_ref(), e).expect("open");
    let line = json_line(e, &rec, &|_| None, SubjectExport::Resolved);
    assert!(
        line.contains("\"event\":\"export_lost\"") && line.contains("\"export_target\":1,\"from\":40,\"below\":52"),
        "{line}"
    );
    let frame = syslog_frame(&rec, &line, "host", 1);
    assert!(frame.contains(" <108>1 "), "a loss is a warning: {frame}");
    let none = log.record(
        2_000,
        T,
        None,
        None,
        AuditEvent::ExportLost {
            target: 1,
            from: 40,
            below: 40,
        },
    );
    assert!(log.read(none.expect("appended")).is_err(), "a loss of no record was read back");
}

/// A QUARANTINE THAT SKIPS NUMBERS SAYS WHICH, AND ONLY THEN (ledger L-2766):
/// a chain of three resumed at a hundred, for what an export may have sent
/// on, names three to a hundred in the record after its own. Resumed where the
/// old one ended, it skips nothing and says nothing.
#[test]
fn a_quarantine_names_the_numbers_it_skips() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    for (floor, skipped) in [(100, Some(3)), (2, None)] {
        let dir = Dir::new(&format!("skips-{floor}"));
        let other = Dir::new(&format!("skips-{floor}-beacons"));
        let (wal, beacons) = (dir.0.join("audit.wal"), other.0.join("beacons"));
        let mut log = durable(&wal, &r, &beacons).expect("open");
        for i in 0..3 {
            log.record(i, T, None, None, AuditEvent::privileged("TRACE")).expect("r");
        }
        log.beacon().expect("beacon");
        drop(log);
        let (log, q) = AuditLog::quarantine(
            &wal,
            cipher(&r),
            rng(3),
            Retention::default(),
            Box::new(FileBeacons::new(&beacons)),
            100,
            9_000,
            floor,
        )
        .expect("quarantine");
        let start = floor.max(3);
        assert_eq!((q.resumes_at, q.skipped_from), (start, skipped));
        assert!(matches!(log.read(start).expect("opens").event, AuditEvent::Quarantined { resumes_at, .. } if resumes_at == start));
        let next = log.read(start + 1).map(|r| r.event).ok();
        let named = skipped.map(|from| AuditEvent::NumbersSkipped { from, below: start });
        assert_eq!(next, named, "the new chain does not say which numbers it skipped");
        if let Some(event) = &named {
            let e = &log.entries_from(start + 1)[0];
            let line = json_line(e, &log.read(e.seq).expect("opens"), &|_| None, SubjectExport::Resolved);
            assert_eq!((event.class(), event.name()), (EventClass::Privileged, "numbers_skipped"));
            assert!(
                line.contains("\"event\":\"numbers_skipped\"") && line.contains("\"from\":3,\"below\":100"),
                "{line}"
            );
        }
        drop(log);
        assert!(durable(&wal, &r, &beacons).is_ok(), "the new chain does not open");
    }
}
