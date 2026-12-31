#![allow(clippy::disallowed_methods)]
//! What a build that cannot read a counted record does with a chain that
//! holds some: it opens the chain, verifies it and rotates it, and only its
//! reads of those records fail.
//!
//! # What this guards
//!
//! A record counting a refusal repeated within its interval (remediation plan
//! M28) is written in a record format of its own, and so is one reporting
//! events dropped before it (M34). A build from before them decodes either as
//! nothing it wrote, `Malformed`. Whether such a build refuses a chain that
//! holds them turns on what its open, its verifier and its rotation decode,
//! and the answer is in the book's known limits and the upgrade notes:
//!
//! - the open decodes a payload only to find the record that names where a
//!   rotated chain starts, and only the server's own privileged records, and
//!   it passes over one that does not decode;
//! - the verifier decodes nothing more than the open does;
//! - rotation reads the plaintext headers alone.
//!
//! So the chain opens, verifies and rotates, a read of a counted record
//! reports `Malformed`, and an export, which renders only what decodes,
//! passes over it. The old decoder is simulated by a cipher that changes the
//! format byte of every record not in the first format after it opens: the
//! record then decodes to nothing, as it did there.
//!
//! The canary: an open that propagates a record it cannot decode, rather
//! than passing over it, refuses the rotated chain here, whose newest
//! privileged record reports a loss.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_audit::{
    AuditCipher, AuditError, AuditEvent, AuditLog, AuditRecord, BeaconCheck, Dropped, EventClass, FileBeacons, KeyRingCipher,
    Retention, SchemaName, StatementDigest, SubjectExport, json_line, open_entry, verify_chain, verify_file,
};
use engram_crypto::{DeterministicKeyRng, KeyError, KeyRing, KeyRingConfig, KeyRng, KeyTable, LocalCustodian, MemoryKeyTable};
use engram_key::Realm;
use engram_log::ChainVerify;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-audit-format-{tag}-{}-{}",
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

fn cipher() -> Arc<dyn AuditCipher> {
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng(1))),
        Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
        rng(2),
        KeyRingConfig::default(),
    ));
    Arc::new(KeyRingCipher::new(ring, 0).expect("the audit key"))
}

/// The audit key as a build from before counted records reads with it: every
/// payload opens, but one in a record format that build never wrote reads as
/// nothing it knows.
struct FirstFormatOnly(Arc<dyn AuditCipher>);

impl AuditCipher for FirstFormatOnly {
    fn seal(&self, plain: &[u8], binding: &[u8]) -> Result<Vec<u8>, KeyError> {
        self.0.seal(plain, binding)
    }
    fn open(&self, sealed: &[u8], binding: &[u8]) -> Result<Vec<u8>, AuditError> {
        let mut plain = self.0.open(sealed, binding)?;
        if let Some(format) = plain.first_mut().filter(|f| **f != 1) {
            *format = 0xFF;
        }
        Ok(plain)
    }
    fn keyed_hash(&self, domain: &[u8], data: &[u8]) -> Result<[u8; 32], KeyError> {
        self.0.keyed_hash(domain, data)
    }
}

const TENANT: Realm = Realm(7);

fn open(wal: &Path, beacons: &Path, c: Arc<dyn AuditCipher>, retention: Retention) -> Result<AuditLog, AuditError> {
    AuditLog::open(wal, c, rng(3), retention, Box::new(FileBeacons::new(beacons)), 1_000)
}

/// Retention of ten seconds for every class.
fn ten_seconds() -> Retention {
    Retention {
        default_ms: 10_000,
        per_class: BTreeMap::new(),
    }
}

/// A chain this build wrote, beaconed at its end: a record of one event, a
/// denial and a throttled login each counted, and a privileged record of the
/// server's own reporting events dropped before it. Returns the sequence of
/// each, in that order.
fn a_chain_with_counted_records(wal: &Path, beacons: &Path, c: &Arc<dyn AuditCipher>) -> [u64; 4] {
    let mut log = open(wal, beacons, Arc::clone(c), ten_seconds()).expect("a new chain");
    let one = log.record(1, TENANT, None, Some(1), AuditEvent::tls_refused()).expect("one event");
    let denied = AuditEvent::denied("READ", SchemaName("Person.salary".into()), StatementDigest([9; 32]));
    let denials = log.append_counted(2, TENANT, None, Some(2), denied, 41).expect("counted denials");
    let throttled = log
        .append_counted(3, TENANT, None, Some(3), AuditEvent::login_throttled(7), 7)
        .expect("counted logins");
    log.report_dropped(2, one);
    let loss = log
        .append(4, Realm(0), None, None, AuditEvent::privileged("audit events dropped"))
        .expect("a reported loss");
    log.sync().expect("sync");
    log.beacon().expect("beacon");
    [one, denials, throttled, loss]
}

/// The records' format bytes, as this build wrote them: the first format,
/// two counted ones, and one reporting a loss.
fn formats(log: &AuditLog, c: &dyn AuditCipher, seqs: &[u64]) -> Vec<u8> {
    seqs.iter()
        .map(|&s| {
            let e = &log.entries_from(s)[0];
            let binding = [&s.to_be_bytes()[..], &e.header.encode()].concat();
            c.open(&e.payload, &binding).expect("opens")[0]
        })
        .collect()
}

#[test]
fn a_build_that_cannot_read_counted_records_still_opens_their_chain() {
    let dir = Dir::new("open");
    let wal = dir.0.join("audit.wal");
    let beacons = dir.0.join("beacons");
    let c = cipher();
    let seqs = a_chain_with_counted_records(&wal, &beacons, &c);
    let old: Arc<dyn AuditCipher> = Arc::new(FirstFormatOnly(Arc::clone(&c)));

    let mut log = open(&wal, &beacons, Arc::clone(&old), ten_seconds())
        .unwrap_or_else(|e| panic!("a build that cannot read counted records refused their chain: {e}"));
    assert_eq!(formats(&log, c.as_ref(), &seqs), [1, 2, 2, 3], "the chain does not hold what the test means it to");
    assert_eq!(log.len(), 4);
    // It goes on writing the chain, in the format it knows, and opens it
    // again.
    let next = log.record(5, TENANT, None, Some(5), AuditEvent::tls_refused()).expect("a record");
    log.beacon_if_advanced().expect("beacon");
    drop(log);
    let log = open(&wal, &beacons, Arc::clone(&old), ten_seconds()).expect("reopened");
    assert_eq!(log.len(), next + 1);
    // This build opens it too, every record read.
    drop(log);
    let log = open(&wal, &beacons, Arc::clone(&c), ten_seconds()).expect("this build reopens it");
    assert_eq!(log.read(seqs[1]).expect("a counted record").count, 41);

    // A build older still, which reads the log's first file format alone,
    // refuses the file by its version before it reads a record: the chain is
    // stamped with the log's current format as it is opened for writing.
    let bytes = std::fs::read(&wal).expect("read the chain");
    let version = u32::from_be_bytes(bytes[8..12].try_into().expect("4"));
    assert_eq!(version, engram_log::WAL_FORMAT_VERSION);
    assert!(version >= 2, "the chain file is stamped with the log's first format: {version}");
}

#[test]
fn a_chain_holding_counted_records_opens_under_a_reader_that_cannot_decode_them() {
    let dir = Dir::new("read");
    let wal = dir.0.join("audit.wal");
    let beacons = dir.0.join("beacons");
    let c = cipher();
    let seqs = a_chain_with_counted_records(&wal, &beacons, &c);
    let old: Arc<dyn AuditCipher> = Arc::new(FirstFormatOnly(Arc::clone(&c)));
    let log = open(&wal, &beacons, Arc::clone(&old), ten_seconds()).expect("opens");

    // Its reads of the records it cannot decode say so, and of the rest read
    // them.
    assert!(log.read(seqs[0]).is_ok(), "a record of one event did not read");
    for &s in &seqs[1..] {
        assert!(
            matches!(log.read(s), Err(AuditError::Malformed)),
            "record {s}, in a format this reader never wrote, read as {:?}",
            log.read(s)
        );
    }
    // An export renders what decodes, and passes over the rest.
    let exported: Vec<String> = log
        .entries_from(0)
        .iter()
        .filter_map(|e| open_entry(old.as_ref(), e).ok().map(|r| json_line(e, &r, &|_| None, SubjectExport::Pseudonymous)))
        .collect();
    assert_eq!(exported.len(), 1, "{exported:#?}");
    assert!(exported[0].starts_with(&format!("{{\"seq\":{},", seqs[0])), "{}", exported[0]);
}

#[test]
fn a_chain_holding_counted_records_opens_verifies_and_rotates_where_their_format_is_unknown() {
    let dir = Dir::new("rotate");
    let wal = dir.0.join("audit.wal");
    let beacons = dir.0.join("beacons");
    let c = cipher();
    let seqs = a_chain_with_counted_records(&wal, &beacons, &c);
    let old: Arc<dyn AuditCipher> = Arc::new(FirstFormatOnly(Arc::clone(&c)));

    let verified = verify_chain(&wal, Some(&FileBeacons::new(&beacons)), Some(old.as_ref())).expect("verifies");
    assert!(verified.stands(), "the verifier refused a chain holding counted records: {verified:?}");

    // A record past its retention after them, so the rotation drops every
    // counted record and keeps it; then, after the rotation, another loss
    // reported on a privileged record of the server's own — the newest such
    // record, which the open passes over on its way to the rotation's.
    let mut log = open(&wal, &beacons, Arc::clone(&old), ten_seconds()).expect("opens");
    log.record(100_000, TENANT, None, Some(6), AuditEvent::tls_refused()).expect("a later record");
    let dropped = log.rotate(50_000).expect("rotates");
    assert_eq!(dropped, seqs.len() as u64, "the rotation dropped other than the expired prefix");
    log.report_dropped(1, 4);
    log.append(100_001, Realm(0), None, None, AuditEvent::privileged("audit events dropped"))
        .expect("a reported loss");
    log.sync().expect("sync");
    log.beacon().expect("beacon");
    let last = log.len() - 1;
    assert!(matches!(log.read(last), Err(AuditError::Malformed)), "the newest record is not one this reader cannot decode");
    drop(log);

    let log = open(&wal, &beacons, Arc::clone(&old), ten_seconds())
        .unwrap_or_else(|e| panic!("a rotated chain holding a record this reader cannot decode was refused: {e}"));
    assert_eq!(log.first_retained(), seqs.len() as u64);
    assert!(
        log.entries_from(0)
            .iter()
            .any(|e| EventClass::from_kind(e.header.kind) == Some(EventClass::Privileged)
                && matches!(open_entry(old.as_ref(), e).map(|r| r.event), Ok(AuditEvent::Rotated { .. }))),
        "the rotation's own record is not in the chain"
    );
    drop(log);
    let report = verify_chain(&wal, Some(&FileBeacons::new(&beacons)), Some(old.as_ref())).expect("verifies");
    assert!(report.stands() && report.anchor_named == Some(true), "{report:?}");
    let (v, check) = verify_file(&wal, &FileBeacons::new(&beacons)).expect("verifies keylessly");
    assert!(matches!(v, ChainVerify::Intact { .. }), "{v:?}");
    assert_eq!(check, BeaconCheck::Consistent);
}

/// A rotation made while a loss is pending — reported, and not yet carried,
/// because the record that was to carry it could not be written — names the
/// start it leaves in the first record format, and the loss goes on the
/// record after it. Carried on the rotation's own record, it made that record
/// one a build that cannot read a report of a loss decodes as nothing, and
/// that build refused the rotated chain as one whose start no record names.
#[test]
fn a_rotation_with_a_loss_pending_names_its_start_in_the_first_format() {
    let dir = Dir::new("rotate-loss");
    let wal = dir.0.join("audit.wal");
    let beacons = dir.0.join("beacons");
    let c = cipher();
    let mut log = open(&wal, &beacons, Arc::clone(&c), ten_seconds()).expect("a new chain");
    let expired = log.record(1, TENANT, None, Some(1), AuditEvent::tls_refused()).expect("a record past its retention");
    log.record(100_000, TENANT, None, Some(2), AuditEvent::tls_refused()).expect("a record kept");
    log.report_dropped(3, expired);
    let rotation = log.len();
    assert_eq!(log.rotate(50_000).expect("rotates"), 1, "the rotation dropped other than the expired record");
    assert!(
        matches!(log.read(rotation).map(|r| r.event), Ok(AuditEvent::Rotated { below: 1 })),
        "the control: the rotation's own record is where the test means it to be"
    );
    assert_eq!(formats(&log, c.as_ref(), &[rotation]), [1], "the rotation's record carried the loss pending");
    assert_eq!(
        log.dropped(),
        Some(Dropped { events: 3, since: expired }),
        "the loss pending was not held over to the record after the rotation's"
    );
    let next = log.record(100_001, TENANT, None, Some(3), AuditEvent::tls_refused()).expect("the next record");
    assert_eq!(
        log.read(next).expect("opens").dropped,
        Some(Dropped { events: 3, since: expired }),
        "the record after the rotation's does not report the loss"
    );
    drop(log);

    let old: Arc<dyn AuditCipher> = Arc::new(FirstFormatOnly(Arc::clone(&c)));
    let log = open(&wal, &beacons, old, ten_seconds())
        .unwrap_or_else(|e| panic!("a build that cannot read a report of a loss refused the rotated chain: {e}"));
    assert_eq!(log.first_retained(), 1);
}

/// The audit key as a build from before the exports' own events reads with it
/// (ledger L-2766): every payload opens, but the kind of one that names
/// records an export was not sent, or numbers a quarantine skipped, is a byte
/// that build never wrote. Both are the server's own, written with no actor
/// and no connection, so the kind is the byte after the format, the time, the
/// realm and those two.
struct BeforeTheExportsEvents(Arc<dyn AuditCipher>);

impl AuditCipher for BeforeTheExportsEvents {
    fn seal(&self, plain: &[u8], binding: &[u8]) -> Result<Vec<u8>, KeyError> {
        self.0.seal(plain, binding)
    }
    fn open(&self, sealed: &[u8], binding: &[u8]) -> Result<Vec<u8>, AuditError> {
        const KIND: usize = 1 + 8 + 4 + 1 + 1;
        let mut plain = self.0.open(sealed, binding)?;
        let new = AuditRecord::decode(&plain)
            .is_some_and(|r| matches!(r.event, AuditEvent::ExportLost { .. } | AuditEvent::NumbersSkipped { .. }));
        if new {
            assert!(matches!(plain[KIND], 34 | 35), "the fixture: the kind is not at byte {KIND}: {plain:?}");
            plain[KIND] = 0xFF;
        }
        Ok(plain)
    }
    fn keyed_hash(&self, domain: &[u8], data: &[u8]) -> Result<[u8; 32], KeyError> {
        self.0.keyed_hash(domain, data)
    }
}

/// GOING BACK A VERSION KEEPS THE CHAIN: a build that does not know the
/// records an export's bound and a quarantine write still opens, verifies and
/// rotates the chain they are on, and reads every other record. Those read as
/// malformed there. So it is for a chain rotated at the bound, and for one a
/// quarantine started past numbers it skipped.
#[test]
fn a_chain_holding_the_exports_new_events_opens_verifies_and_rotates_where_they_are_unknown() {
    let dir = Dir::new("exports");
    let (wal, beacons) = (dir.0.join("audit.wal"), dir.0.join("beacons"));
    let c = cipher();
    let old: Arc<dyn AuditCipher> = Arc::new(BeforeTheExportsEvents(Arc::clone(&c)));
    let stands = |when: &str| {
        let report = verify_chain(&wal, Some(&FileBeacons::new(&beacons)), Some(old.as_ref())).unwrap_or_else(|e| {
            panic!("a chain holding events this reader does not know was refused by the verifier, {when}: {e}")
        });
        assert!(report.stands() && report.anchor_named == Some(true), "{when}: {report:?}");
    };

    let mut log = open(&wal, &beacons, Arc::clone(&c), ten_seconds()).expect("a new chain");
    for i in 0..3 {
        log.record(i, TENANT, None, Some(i), AuditEvent::tls_refused()).expect("a record");
    }
    // Records 3 and 4, and the newest of the server's own after them.
    let done = log.rotate_exported(50_000, &[0], 0).expect("rotates");
    assert_eq!((done.dropped, done.lost), (3, vec![(0, 0, 3)]), "the control: the rotation let them go unsent");
    let newest = AuditEvent::ExportLost {
        target: 1,
        from: 1,
        below: 3,
    };
    log.record(50_001, Realm(0), None, None, newest).expect("another");
    log.beacon().expect("beacon");
    assert!(log.read(3).is_ok() && log.read(5).is_ok(), "the control: this build reads them");
    drop(log);

    stands("rotated at the bound");
    let mut log = open(&wal, &beacons, Arc::clone(&old), ten_seconds())
        .unwrap_or_else(|e| panic!("a chain holding events this reader does not know was refused: {e}"));
    assert_eq!(log.first_retained(), 3);
    for unknown in [3, 5] {
        assert!(matches!(log.read(unknown), Err(AuditError::Malformed)), "record {unknown}: {:?}", log.read(unknown));
    }
    assert!(matches!(log.read(4).expect("opens").event, AuditEvent::Rotated { below: 3 }));
    assert_eq!(log.rotate(80_000).expect("rotates past them"), 3);
    log.record(80_001, TENANT, None, Some(9), AuditEvent::tls_refused()).expect("goes on writing");
    log.beacon().expect("beacon");
    drop(log);
    stands("rotated again by the older build");

    let store = Box::new(FileBeacons::new(&beacons));
    let (log, q) = AuditLog::quarantine(&wal, Arc::clone(&c), rng(3), ten_seconds(), store, 1_000, 90_000, 500)
        .expect("quarantined");
    assert!(q.resumes_at == 500 && q.skipped_from.is_some(), "the control: numbers were skipped: {q:?}");
    drop(log);
    stands("quarantined past numbers it skipped");
    let log = open(&wal, &beacons, old, ten_seconds())
        .unwrap_or_else(|e| panic!("a chain holding events this reader does not know was refused: {e}"));
    assert!(matches!(log.read(500).expect("opens").event, AuditEvent::Quarantined { .. }));
    assert!(matches!(log.read(501), Err(AuditError::Malformed)), "{:?}", log.read(501));
}
