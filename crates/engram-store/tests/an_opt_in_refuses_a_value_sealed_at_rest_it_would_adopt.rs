#![allow(clippy::disallowed_methods)]
//! The open that opts a directory in to encryption at rest adopts what it
//! holds: its segment files written without the keys, and its log's records
//! no beacon covers, each taken as the plaintext it should be (remediation
//! plan M20). A value in either of them flagged sealed at rest is proof the
//! directory was sealed — a store that does not seal writes none — and no
//! legitimate flow puts one there: an opt-in a crash interrupted leaves an
//! adoption beacon and keyed segments. A writer without the keys who re-hashed
//! a sealed directory's segments as unkeyed, the sealed values inside them
//! unchanged, and rewrote its log without beacons left the moved-directory
//! probe nothing to read (it reads segment footers and the log's records),
//! and the opt-in adopted the files and whatever was planted with them. The
//! opt-in's replay and rewrite read every value already: such a value refuses
//! the open, by name.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_log::{CommitLog, Entry, Wal, is_beacon};
use engram_store::{AtRest, Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-optin-planted-{tag}-{}-{}",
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

fn px() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

/// One ring, the sealed directory's, which moves with it.
fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

/// The records of a log a store sealed at rest wrote, but its beacons: a
/// value sealed at rest under `ring`.
fn sealed_records(ring: &Arc<KeyRing>) -> Vec<Entry> {
    let d = Dir::new("source");
    let wal = d.0.join("engram.wal");
    {
        let s = Store::open_wal_with(&wal, Some(AtRest::new(Arc::clone(ring), Arc::new(|| 1_000)))).expect("open");
        s.put(&px(), b"k", StoredValue::Plain(b"sealed at rest".to_vec())).expect("put");
    }
    let (entries, _) = Wal::open(&wal).expect("read");
    let records: Vec<Entry> = entries.into_iter().filter(|e| !is_beacon(&e.header)).collect();
    assert!(!records.is_empty());
    records
}

/// An opt-in's keys: the ring, adopting what the directory holds.
fn opting_in(ring: &Arc<KeyRing>) -> Arc<AtRest> {
    let ar = AtRest::new(Arc::clone(ring), Arc::new(|| 2_000));
    ar.set_opting_in(true);
    ar
}

/// A log rewritten without beacons, its sealed records chained again from
/// the start: the opt-in that adopts it refuses the value sealed at rest.
#[test]
fn an_opt_in_refuses_a_log_record_sealed_at_rest_that_no_beacon_covers() {
    let ring = ring();
    let records = sealed_records(&ring);
    let d = Dir::new("log");
    let wal = d.0.join("engram.wal");
    {
        let (_, w) = Wal::open(&wal).expect("a new log");
        let mut log = CommitLog::new();
        log.attach_sink(w);
        for e in &records {
            log.append(e.header, e.payload.clone());
        }
        log.sync().expect("sync");
    }
    let refused = Store::open_wal_with(&wal, Some(opting_in(&ring)))
        .map(|_| ())
        .expect_err("an opt-in adopted a value sealed at rest");
    assert!(refused.to_string().contains("sealed at rest") && refused.to_string().contains("opt"), "by name: {refused}");
}

/// The log above with a record put first whose header says it is a beacon
/// and whose payload is anything (the review of the follow-up L-1308). The
/// check read what the opt-in adopts as the records before the first beacon
/// header, never asking whether the beacon authenticated: one forged record
/// first, and every sealed record after it was adopted. The beacon is checked
/// under the keys, and refuses the open by name.
#[test]
fn an_opt_in_refuses_a_forged_beacon_ahead_of_what_it_would_adopt() {
    let ring = ring();
    let records = sealed_records(&ring);
    let d = Dir::new("forged");
    let wal = d.0.join("engram.wal");
    {
        let (_, w) = Wal::open(&wal).expect("a new log");
        let mut log = CommitLog::new();
        log.attach_sink(w);
        let mut forged = records[0].header;
        forged.kind = Kind::LOG_BEACON;
        log.append(forged, b"not a beacon anyone keyed".to_vec());
        for e in &records {
            log.append(e.header, e.payload.clone());
        }
        log.sync().expect("sync");
    }
    let refused = Store::open_wal_with(&wal, Some(opting_in(&ring)))
        .map(|_| ())
        .expect_err("an opt-in adopted the sealed records behind a forged beacon");
    assert!(
        refused.to_string().contains("beacon at seq 0") && refused.to_string().contains("does not authenticate"),
        "by name: {refused}"
    );
}

/// Segment files written without a key, holding the value sealed at rest as
/// it was — what a keyless replica of the sealed stream spills — with the
/// log behind them checkpointed away: the opt-in that rewrites them under
/// the keys refuses the value sealed at rest.
#[test]
fn an_opt_in_refuses_an_unkeyed_segment_holding_a_value_sealed_at_rest() {
    let ring = ring();
    let records = sealed_records(&ring);
    let d = Dir::new("paged");
    let wal = d.0.join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(&d.0, 1 << 20, &wal).expect("a keyless paged directory");
        for e in &records {
            store.apply_replicated(e).expect("applied, its ciphertext kept");
        }
        store.seal();
        store.spill_sealed_into(&d.0, &cache).expect("spill");
        store.checkpoint_wal(store.log_len()).expect("the log behind the segment");
    }
    assert!(engram_store::sealed_at_rest_evidence(&d.0).is_none(), "the probe reads nothing of it");
    let refused = Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &wal, Some(opting_in(&ring)))
        .map(|_| ())
        .expect_err("an opt-in adopted a value sealed at rest");
    assert!(refused.to_string().contains("sealed at rest") && refused.to_string().contains("opt"), "by name: {refused}");
}

/// The control: an opt-in of plaintext adopts it, a log record and a
/// segment alike, and serves it sealed afterwards.
#[test]
fn an_opt_in_of_plaintext_adopts_it() {
    let ring = ring();
    let d = Dir::new("plain");
    let wal = d.0.join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(&d.0, 1 << 20, &wal).expect("a plaintext paged directory");
        store.put(&px(), b"a", StoredValue::Plain(b"in a segment".to_vec())).expect("put");
        store.seal();
        store.spill_sealed_into(&d.0, &cache).expect("spill");
        store.put(&px(), b"b", StoredValue::Plain(b"in the log".to_vec())).expect("put");
    }
    let (store, _) = Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &wal, Some(opting_in(&ring))).expect("adopted");
    assert_eq!(store.get(&px(), b"a"), Some(b"in a segment".to_vec()));
    assert_eq!(store.get(&px(), b"b"), Some(b"in the log".to_vec()));
}
