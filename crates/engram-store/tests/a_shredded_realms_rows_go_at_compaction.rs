#![allow(clippy::disallowed_methods)]
//! A shred's range tombstone (remediation plan L10): once a realm is
//! shredded, compaction drops every version of every row of it — its sealed
//! values, which open for no one already, and its structural rows (adjacency,
//! label membership), which hold no value to seal and would otherwise keep
//! the realm's topology and row keys on disk for as long as the directory
//! lives. Its neighbour loses nothing.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{AtRest, Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-shred-rows-{tag}-{}-{}",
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

fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [3; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

fn prefix(realm: u32, kind: Kind) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(1),
        kind,
        partition: Partition(1),
    }
}

/// A row key no file holds by accident: the realm and the row in it.
fn row_key(realm: u32, i: u32) -> Vec<u8> {
    let mut k = format!("ROWKEY-{realm}-").into_bytes();
    k.extend_from_slice(blake3::hash(&[realm.to_le_bytes(), i.to_le_bytes()].concat()).to_hex()[..24].as_bytes());
    k
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Every file under `dir` holding any of `needles`.
fn files_holding(dir: &Path, needles: &[Vec<u8>]) -> Vec<String> {
    let mut hits = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let p = entry.expect("entry").path();
        if !p.is_file() {
            continue;
        }
        let bytes = std::fs::read(&p).expect("read");
        if needles.iter().any(|n| contains(&bytes, n)) {
            hits.push(p.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    hits
}

/// Rows `from..to` of `realm`: a sealed value under each node key, and a
/// structural row — an empty value, sealed by nothing — under an adjacency
/// key of the same name.
fn write(store: &Store, realm: u32, from: u32, to: u32) -> Vec<Vec<u8>> {
    let mut keys = Vec::new();
    for i in from..to {
        let k = row_key(realm, i);
        store
            .put(&prefix(realm, Kind::NODE), &k, StoredValue::Plain(format!("value {i}").into_bytes()))
            .expect("put");
        store
            .put(&prefix(realm, Kind::ADJACENCY), &k, StoredValue::Plain(Vec::new()))
            .expect("structural");
        keys.push(k);
    }
    keys
}

fn rows(store: &Store, realm: u32) -> usize {
    store.scan_body_prefix(&prefix(realm, Kind::NODE), b"").len()
        + store.scan_body_prefix(&prefix(realm, Kind::ADJACENCY), b"").len()
}

#[test]
fn a_shredded_realms_rows_are_dropped_at_compaction() {
    let d = Dir::new("paged");
    let ring = ring();
    let ar = AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000));
    let open = || {
        Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), Some(Arc::clone(&ar)))
            .expect("open paged with its WAL")
    };
    let (store, cache) = open();
    let mut shredded = write(&store, 2, 0, 30);
    let kept = write(&store, 1, 0, 30);
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
    shredded.extend(write(&store, 2, 30, 40));
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill again");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint again");
    assert!(
        files_holding(&d.0, &shredded).iter().any(|f| f.ends_with(".seg")),
        "the control: before the shred the realm's row keys are in its segments"
    );

    ar.shred(Realm(2)).expect("shred realm 2");
    store.compact_paged_to_dir(&d.0, &cache).expect("compact");

    assert_eq!(
        files_holding(&d.0, &shredded),
        Vec::<String>::new(),
        "a file still holds a row of the shredded realm after compaction"
    );
    assert_eq!(rows(&store, 2), 0, "a structural row of the shredded realm is still served");
    assert_eq!(rows(&store, 1), 60, "the neighbour lost rows");
    assert!(
        files_holding(&d.0, &kept).iter().any(|f| f.ends_with(".seg")),
        "the scan finds what it looks for: the neighbour's row keys are on disk"
    );
    drop(store);

    // And after a restart, where the drop comes from the key ring itself.
    let (store, _) = open();
    assert_eq!(rows(&store, 2), 0);
    assert_eq!(rows(&store, 1), 60);
    assert!(store.realms_dropped().contains(&Realm(2)), "the ring's shred is the range tombstone");
}

/// A resident store compacts a young run and keeps a dominant base: a base
/// holding a shredded realm's rows is merged too, so nothing of it is kept.
#[test]
fn a_shredded_realms_rows_leave_a_resident_base_at_compaction() {
    let ring = ring();
    let ar = AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000));
    let store = Store::with_at_rest(Arc::clone(&ar));
    write(&store, 2, 0, 100);
    write(&store, 1, 0, 100);
    store.seal();
    // A small young segment above a base more than twice its size.
    write(&store, 1, 100, 101);
    store.seal();
    assert_eq!(rows(&store, 2), 200, "the control: the realm's structural rows are served before the shred");
    ar.shred(Realm(2)).expect("shred");
    let (retired, dropped) = store.compact();
    assert!(retired >= 200 && dropped >= 200, "the realm's rows were retired: {retired} versions, {dropped} keys");
    assert_eq!(rows(&store, 2), 0, "a structural row of the shredded realm survived compaction");
    assert_eq!(rows(&store, 1), 202, "the neighbour lost rows");
    assert_eq!(store.segment_count(), 1, "the base was merged with the young run");
    // Nothing left to drop: the next compaction keeps the base tier again.
    write(&store, 1, 101, 102);
    store.seal();
    store.compact();
    assert_eq!(rows(&store, 1), 204);
}

/// The range tombstone on its own, in a store with no keys: queued, it drops
/// the realm's rows at the next compaction.
#[test]
fn a_queued_range_tombstone_drops_a_realms_rows_in_a_store_without_keys() {
    let store = Store::new();
    write(&store, 2, 0, 10);
    write(&store, 1, 0, 10);
    store.seal();
    store.drop_realm_rows(Realm(2));
    assert!(store.realms_dropped().contains(&Realm(2)));
    assert_eq!(rows(&store, 2), 20, "the drop happens at compaction, not before");
    store.compact();
    assert_eq!(rows(&store, 2), 0);
    assert_eq!(rows(&store, 1), 20);
}

/// A history purge (remediation plan L10, from R1's close-out): a value a
/// shred deleted — a shredded column's value its backfill never reached,
/// superseded once before — and a blind-index row, whose tag is its key and
/// so never sealed, leave no version in any segment or in the WAL once the
/// purge the shred asks for has run: a seal, a spill and a checkpoint of the
/// log, then a compaction of every segment. Opened with the keys, nothing of
/// them is found; before the purge, the control finds both.
#[test]
fn a_purge_leaves_no_version_of_a_deleted_value_in_any_segment_or_the_wal() {
    let d = Dir::new("purge");
    let ring = ring();
    let ar = AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000));
    let open = || {
        Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), Some(Arc::clone(&ar)))
            .expect("open paged with its WAL")
    };
    let (store, cache) = open();
    let node = prefix(1, Kind::NODE);
    let blind = prefix(1, Kind::INDEX_ENTRY);
    let key = row_key(1, 0);
    let tag = row_key(1, 1);
    let (first, second) = (b"SUPERSEDED-salary-100".to_vec(), b"SUPERSEDED-salary-250".to_vec());
    store.put(&node, &key, StoredValue::Plain(first.clone())).expect("put");
    let at_first = store.now_ts();
    store.put(&node, &key, StoredValue::Plain(second.clone())).expect("put again");
    store.put(&blind, &tag, StoredValue::Plain(Vec::new())).expect("a blind row");
    // A neighbour row, which the purge keeps.
    store.put(&node, &row_key(1, 2), StoredValue::Plain(b"kept".to_vec())).expect("put");
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
    // The shred's deletes.
    store.delete(&node, &key);
    store.delete(&blind, &tag);
    assert_eq!(store.get(&node, &key), None);
    assert_eq!(
        store.get_at(&node, &key, at_first),
        Some(first.clone()),
        "the control: before the purge the superseded version opens at its timestamp"
    );
    assert!(!files_holding(&d.0, std::slice::from_ref(&tag)).is_empty(), "the control: the blind row's key is on disk");

    // The pass the server's maintenance runs when a purge is asked.
    store.request_history_purge();
    assert!(store.take_history_purge(), "the request is taken once");
    assert!(!store.take_history_purge());
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
    store.compact_paged_purging(&d.0, &cache, None).expect("compact");

    assert_eq!(store.get_at(&node, &key, at_first), None, "a superseded version outlived the purge");
    assert_eq!(files_holding(&d.0, &[tag.clone(), key.clone()]), Vec::<String>::new(), "a deleted row's key outlived the purge");
    assert_eq!(store.get(&node, &row_key(1, 2)), Some(b"kept".to_vec()), "the neighbour row is kept");
    // A write after the purge, which the log holds: the scan of the log
    // below reads what it holds, and is not passing over an empty one.
    let after = row_key(1, 3);
    store.put(&node, &after, StoredValue::Plain(b"after the purge".to_vec())).expect("put");
    drop(store);
    let (store, _) = open();
    let mut read = 0;
    for e in store.log_tail(0) {
        if let Some((body, value)) = store.log_entry_opened(&e).expect("opened with its keys") {
            assert!(body != key && body != tag, "the WAL still holds a deleted row: {body:?}");
            let v = value.unwrap_or_default();
            assert!(v != first && v != second, "the WAL still holds a superseded value");
            read += usize::from(body == after);
        }
    }
    assert_eq!(read, 1, "the control: the log's scan found the write made after the purge");
    assert_eq!(store.get(&node, &row_key(1, 2)), Some(b"kept".to_vec()));
}

/// Every start re-runs each past shred's completion, and a purge is a
/// rewrite of every segment: so one is asked only while something of the
/// dropped rows may still be held, in a segment or the tail (the R3 review of
/// NEW-8+L10). Once a purge has dropped a realm's rows, queueing the realm
/// again — at the next start — asks for nothing, and a realm or a namespace
/// whose rows are still there is asked for.
#[test]
fn a_purge_is_asked_only_while_a_dropped_realms_rows_may_be_held() {
    let d = Dir::new("asked");
    let ring = ring();
    let ar = AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000));
    let open = || {
        Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), Some(Arc::clone(&ar)))
            .expect("open paged with its WAL")
    };
    let (store, cache) = open();
    for (from, to) in [(0, 20), (20, 40)] {
        write(&store, 2, from, to);
        write(&store, 1, from, to);
        store.seal();
        let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
        store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
    }
    ar.shred(Realm(2)).expect("shred realm 2");
    store.drop_realm_rows(Realm(2));
    assert!(store.take_history_purge(), "the control: the realm's rows are held, and a purge is asked");
    let pass = store.history_purge_pass();

    // The purge, as the maintenance pass runs it, to the end that says it is
    // done: the record that it was owed goes with it.
    store.seal();
    store.compact_paged_purging(&d.0, &cache, None).expect("purge");
    store.history_purge_done(pass);
    assert_eq!(rows(&store, 2), 0, "the purge dropped the realm's rows");
    store.drop_realm_rows(Realm(2));
    assert!(!store.take_history_purge(), "a purge was asked for a realm nothing of which is held");
    drop(store);

    // A restart, which re-runs the shred's completion.
    let (store, _) = open();
    store.drop_realm_rows(Realm(2));
    assert!(!store.take_history_purge(), "every start asks for a rewrite of every segment");
    // Rows still held — in the tail, or sealed — are asked for.
    write(&store, 3, 0, 5);
    store.drop_realm_rows(Realm(3));
    assert!(store.take_history_purge(), "a realm whose rows sit in the tail is purged");
    store.drop_namespace_rows(Realm(1), Namespace(9));
    assert!(!store.take_history_purge(), "a namespace nothing of which is held asks for nothing");
    store.drop_namespace_rows(Realm(1), Namespace(1));
    assert!(store.take_history_purge(), "a namespace whose rows are sealed is purged");
}

/// A purge of a store compacted to one segment rewrites it (the R3 review of
/// NEW-8+L10): a compaction of one segment is otherwise skipped as already
/// done, and the dropped realm's rows, and every superseded version, stayed
/// in it.
#[test]
fn a_purge_rewrites_a_store_of_one_segment() {
    let d = Dir::new("one-segment");
    let ring = ring();
    let ar = AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000));
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), Some(Arc::clone(&ar)))
            .expect("open paged with its WAL");
    let shredded = write(&store, 2, 0, 20);
    write(&store, 1, 0, 20);
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
    assert_eq!(store.segment_count(), 1);
    assert!(!files_holding(&d.0, &shredded).is_empty(), "the control: the realm's row keys are on disk");
    ar.shred(Realm(2)).expect("shred realm 2");
    store.compact_paged_to_dir(&d.0, &cache).expect("an ordinary compaction");
    assert!(!files_holding(&d.0, &shredded).is_empty(), "the premise: one segment is not compacted");
    store.compact_paged_purging(&d.0, &cache, None).expect("purge");
    assert_eq!(files_holding(&d.0, &shredded), Vec::<String>::new(), "a purge left the realm's rows in its one segment");
    assert_eq!(rows(&store, 1), 40, "the neighbour lost rows");
}

/// A resident store's purge compacts its base too: a dominant base kept
/// untouched would keep every superseded version in it.
#[test]
fn a_resident_purge_compacts_the_base_too() {
    let store = Store::new();
    let node = prefix(1, Kind::NODE);
    let key = row_key(1, 0);
    store.put(&node, &key, StoredValue::Plain(b"old".to_vec())).expect("put");
    let at_old = store.now_ts();
    write(&store, 1, 10, 200);
    store.seal();
    store.delete(&node, &key);
    store.seal();
    store.compact();
    assert_eq!(store.get_at(&node, &key, at_old), Some(b"old".to_vec()), "the control: a tiered compaction keeps the base");
    store.compact_all();
    assert_eq!(store.get_at(&node, &key, at_old), None, "the full compaction retired it");
    assert_eq!(rows(&store, 1), 380);
}

// ─── A data directory's log (remediation plan L10, F164.b) ──────────────────

/// The pass the server's maintenance runs when a purge is asked of a data
/// directory — a store with a log and no paged directory: a seal, a
/// compaction of every segment, and the rewrite of the log to what the
/// compaction kept; then the record that the purge was owed goes.
fn purge_data_directory(store: &Store) -> Option<engram_store::LogPurge> {
    let pass = store.history_purge_pass();
    store.seal();
    store.compact_all();
    let purged = store.purge_log_history().expect("the log is rewritten");
    store.history_purge_done(pass);
    purged
}

fn open_data_directory(wal: &Path, ar: &Arc<AtRest>) -> Store {
    Store::open_wal_with(wal, Some(Arc::clone(ar))).expect("open the data directory's log")
}

/// A data directory's log is its whole history, and no checkpoint ever cuts
/// it: a shred's purge rewrites it. After the pass, the file holds no row key
/// of the shredded realm and its neighbour's are all there; a restart serves
/// the neighbour's rows, and the write made after the rewrite with them; and
/// a purge with nothing left to drop leaves the log byte for byte.
#[test]
fn a_shredded_realms_records_leave_a_data_directorys_log() {
    let d = Dir::new("data-dir");
    let ar = AtRest::new(ring(), Arc::new(|| 1_000));
    let wal = d.0.join("engram.wal");
    let store = open_data_directory(&wal, &ar);
    let shredded = write(&store, 2, 0, 30);
    let kept = write(&store, 1, 0, 30);
    assert!(!files_holding(&d.0, &shredded).is_empty(), "the control: the realm's row keys are in the log");

    ar.shred(Realm(2)).expect("shred realm 2");
    store.drop_realm_rows(Realm(2));
    assert!(store.take_history_purge(), "a shred whose rows are held asks for a purge");
    let purge = purge_data_directory(&store).expect("the realm's records to drop");
    assert!(purge.dropped >= 60, "{purge:?}");
    assert_eq!(
        files_holding(&d.0, &shredded),
        Vec::<String>::new(),
        "a file still holds a row of the shredded realm after the purge"
    );
    assert_eq!(files_holding(&d.0, &kept), vec!["engram.wal".to_string()], "the neighbour's row keys are in the log");
    assert_eq!(rows(&store, 2), 0);
    assert_eq!(rows(&store, 1), 60);
    let after = write(&store, 1, 30, 31);
    drop(store);

    let store = open_data_directory(&wal, &ar);
    assert_eq!(rows(&store, 2), 0, "the restart brought the shredded realm's rows back");
    assert_eq!(rows(&store, 1), 62, "the neighbour's rows, and the write after the purge");
    assert!(files_holding(&d.0, &after).contains(&"engram.wal".to_string()));
    assert!(matches!(store.verify_log(), engram_log::ChainVerify::Intact { .. }));
    store.drop_realm_rows(Realm(2));
    assert!(!store.take_history_purge(), "the start asked again for a purge of a realm the log no longer holds");
    let bytes = std::fs::read(&wal).expect("the log");
    assert_eq!(purge_data_directory(&store), None, "a purge with nothing to drop rewrote the log");
    assert_eq!(std::fs::read(&wal).expect("the log"), bytes, "a purge with nothing to drop changed the log");
}

/// A shred's deletes — a shredded column's value, superseded once before,
/// and a blind-index row, whose tag is its key — leave no version in a data
/// directory's log once the purge has run: opened with the keys, the log
/// holds neither, and the neighbour row stays. The rewritten log says where
/// its history begins, so a point-in-time view beneath that is refused after
/// a restart, as the compaction refused it before.
#[test]
fn a_purge_leaves_no_version_of_a_deleted_value_in_a_data_directorys_log() {
    let d = Dir::new("data-dir-purge");
    let ar = AtRest::new(ring(), Arc::new(|| 1_000));
    let wal = d.0.join("engram.wal");
    let store = open_data_directory(&wal, &ar);
    let node = prefix(1, Kind::NODE);
    let blind = prefix(1, Kind::INDEX_ENTRY);
    let key = row_key(1, 0);
    let tag = row_key(1, 1);
    let (first, second) = (b"SUPERSEDED-salary-100".to_vec(), b"SUPERSEDED-salary-250".to_vec());
    store.put(&node, &key, StoredValue::Plain(first.clone())).expect("put");
    let at_first = store.now_ts();
    store.put(&node, &key, StoredValue::Plain(second.clone())).expect("put again");
    store.put(&blind, &tag, StoredValue::Plain(Vec::new())).expect("a blind row");
    store.put(&node, &row_key(1, 2), StoredValue::Plain(b"kept".to_vec())).expect("put");
    // The shred's deletes.
    store.delete(&node, &key);
    store.delete(&blind, &tag);
    assert_eq!(store.get_at(&node, &key, at_first), Some(first.clone()), "the control: the superseded version opens");
    assert!(
        !files_holding(&d.0, std::slice::from_ref(&tag)).is_empty(),
        "the control: the blind row's key is in the log"
    );

    store.request_history_purge();
    assert!(store.take_history_purge());
    purge_data_directory(&store).expect("the deleted rows' records to drop");
    assert_eq!(store.get_at(&node, &key, at_first), None, "a superseded version outlived the purge");
    assert_eq!(
        files_holding(&d.0, &[tag.clone(), key.clone()]),
        Vec::<String>::new(),
        "a deleted row's key outlived the purge"
    );
    let after = row_key(1, 3);
    store.put(&node, &after, StoredValue::Plain(b"after the purge".to_vec())).expect("put");
    drop(store);

    let store = open_data_directory(&wal, &ar);
    let mut read = 0;
    for e in store.log_tail(0) {
        if let Some((body, value)) = store.log_entry_opened(&e).expect("opened with its keys") {
            assert!(body != key && body != tag, "the log still holds a deleted row: {body:?}");
            let v = value.unwrap_or_default();
            assert!(v != first && v != second, "the log still holds a superseded value");
            read += usize::from(body == after);
        }
    }
    assert_eq!(read, 1, "the control: the log's scan found the write made after the purge");
    assert_eq!(store.get(&node, &row_key(1, 2)), Some(b"kept".to_vec()), "the neighbour row is kept");
    assert!(store.view_floor() > at_first, "the restart forgot where the log's history begins");
    assert!(store.as_of(at_first).is_err(), "a view beneath the purged history was taken after a restart");
}

/// The purge reads the bulk of the log outside the log latch, so writes go
/// on while it runs. Every write acknowledged before, during and after it is
/// in the log after a restart — none is dropped for a version the store had
/// not yet published — and the shredded realm's are not.
///
/// The writes the race is about are those appended after the purge read
/// where the file ended and before its swap: the purge takes them from
/// memory, under the latches. Its first phase waits here until the writer
/// has acknowledged some after it began, and the purge must say it took
/// records from memory, so the test fails rather than passes when no write
/// landed in that window (the lane review of NEW-8+L10).
#[test]
fn writes_acknowledged_while_a_data_directorys_log_is_purged_survive_a_restart() {
    const FROM_MEMORY: &str = "store.log records a rewrite took from memory";
    let d = Dir::new("data-dir-race");
    let ar = AtRest::new(ring(), Arc::new(|| 1_000));
    let wal = d.0.join("engram.wal");
    let store = open_data_directory(&wal, &ar);
    write(&store, 2, 0, 200);
    write(&store, 1, 0, 200);
    ar.shred(Realm(2)).expect("shred realm 2");
    store.drop_realm_rows(Realm(2));
    store.seal();
    store.compact_all();
    let (started, stop) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let acknowledged = Arc::new(AtomicUsize::new(0));
    let writer = {
        let (store, started, stop, acknowledged) =
            (store.clone(), Arc::clone(&started), Arc::clone(&stop), Arc::clone(&acknowledged));
        std::thread::spawn(move || {
            let mut acked = Vec::new();
            let mut i = 1_000u32;
            while !stop.load(Ordering::Acquire) {
                let k = row_key(1, i);
                store.put(&prefix(1, Kind::NODE), &k, StoredValue::Plain(vec![7])).expect("put");
                acked.push(k);
                acknowledged.fetch_add(1, Ordering::AcqRel);
                started.store(true, Ordering::Release);
                i += 1;
            }
            acked
        })
    };
    while !started.load(Ordering::Acquire) {
        std::thread::yield_now();
    }
    // Once the purge has read where the file ends, the writer acknowledges a
    // few more before the purge reads the file back.
    {
        let acknowledged = Arc::clone(&acknowledged);
        store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
            if phase != "log rewrite begun" {
                return;
            }
            let from = acknowledged.load(Ordering::Acquire);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while acknowledged.load(Ordering::Acquire) < from + 8 && std::time::Instant::now() < deadline {
                std::thread::yield_now();
            }
        })));
    }
    let (purge, trace) = engram_observe::with_trace(|| store.purge_log_history());
    stop.store(true, Ordering::Release);
    store.set_phase_hook(None);
    let purge = purge.expect("the log is rewritten").expect("the realm's records to drop");
    assert!(purge.dropped >= 400, "{purge:?}");
    let acked = writer.join().expect("the writer");
    assert!(
        trace.counters().get(FROM_MEMORY).copied().unwrap_or(0) > 0,
        "the premise: no write was appended between the purge's read of the file and its swap, so the records \
         it takes from memory were never exercised: {:?}",
        trace.counters()
    );
    drop(store);
    let store = open_data_directory(&wal, &ar);
    for k in &acked {
        assert_eq!(store.get(&prefix(1, Kind::NODE), k), Some(vec![7]), "an acknowledged write was lost to the purge");
    }
    assert_eq!(rows(&store, 2), 0);
    assert_eq!(rows(&store, 1), 400 + acked.len());
}

/// A paged store's log is checkpointed behind its spills, whose boundaries
/// are log sequences a renumbering would move: it is purged by its
/// checkpoint, and a rewrite of it is refused by name, the log untouched.
///
/// Refused from its open, not from its first spill (the lane review of
/// NEW-8+L10): before it, every segment is resident and the log still whole
/// from genesis, but a segment sealed then carries its place in the log in
/// the old numbering, and the spill that writes it would checkpoint the log
/// at a sequence a rewrite had moved.
#[test]
fn a_paged_stores_log_is_purged_by_its_checkpoint_and_never_rewritten() {
    let d = Dir::new("paged-refused");
    let ar = AtRest::new(ring(), Arc::new(|| 1_000));
    let wal = d.0.join("engram.wal");
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &wal, Some(Arc::clone(&ar))).expect("open paged");
    write(&store, 2, 0, 5);
    write(&store, 1, 0, 10);
    ar.shred(Realm(2)).expect("shred realm 2");
    store.drop_realm_rows(Realm(2));
    store.seal();
    store.compact_all();
    assert_eq!(store.resident_segment_count(), store.segment_count(), "the premise: nothing is spilled yet");
    let bytes = std::fs::read(&wal).expect("the log");
    let refused = store
        .purge_log_history()
        .expect_err("a paged store's log was not refused before its first spill");
    assert!(refused.to_string().contains("paged"), "{refused}");
    assert_eq!(std::fs::read(&wal).expect("the log"), bytes, "a refused rewrite changed the log");
    store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
    write(&store, 1, 10, 12);
    let bytes = std::fs::read(&wal).expect("the log");
    let refused = store.purge_log_history().expect_err("a paged store's log was rewritten");
    assert!(refused.to_string().contains("paged"), "{refused}");
    assert_eq!(std::fs::read(&wal).expect("the log"), bytes, "a refused rewrite changed the log");
}

/// Under group commit, a write after the purge is made durable by an fsync
/// of the rewritten log: the purge numbers the records again, from fewer,
/// and the watermark of what is synced is set to that numbering, so a write
/// after it is not taken for one an earlier fsync covered.
#[test]
fn a_write_after_a_purge_of_the_log_is_synced_and_not_taken_for_one_already_covered() {
    let d = Dir::new("data-dir-group");
    let ar = AtRest::new(ring(), Arc::new(|| 1_000));
    let wal = d.0.join("engram.wal");
    let store = open_data_directory(&wal, &ar);
    store.set_group_commit(true);
    write(&store, 2, 0, 50);
    write(&store, 1, 0, 5);
    store.sync_pending().expect("sync");
    let synced_before = store.durable_seq();
    ar.shred(Realm(2)).expect("shred realm 2");
    store.drop_realm_rows(Realm(2));
    purge_data_directory(&store).expect("the realm's records to drop");
    assert!(store.log_len() < synced_before, "the premise: the log is shorter than what was synced before");
    assert_eq!(store.durable_seq(), store.log_len(), "everything the rewritten log holds is synced");
    let k = row_key(1, 99);
    store.put(&prefix(1, Kind::NODE), &k, StoredValue::Plain(b"after".to_vec())).expect("put");
    assert!(store.durable_seq() < store.log_len(), "a write after the purge was taken for one already synced");
    assert!(store.sync_pending().expect("sync"), "the write after the purge was not fsynced");
    assert_eq!(store.durable_seq(), store.log_len());
    drop(store);
    let store = open_data_directory(&wal, &ar);
    assert_eq!(store.get(&prefix(1, Kind::NODE), &k), Some(b"after".to_vec()));
}

/// A purge asked of a data directory is owed until the pass that serves it
/// has run, and the directory keeps that across a restart (the lane review
/// of NEW-8+L10). A column shred's purge, a reseal's or a constraint
/// keying's leaves nothing a start could find again: what it deleted is
/// only history, superseded versions and tombstones, which every store
/// holds. So a stop or a crash before the pass, or a pass whose rewrite
/// failed, would leave those records in the log for good. The start after
/// such a stop asks for the purge again.
#[test]
fn a_purge_a_stop_cut_short_is_asked_again_at_the_next_start() {
    let d = Dir::new("data-dir-owed");
    let ar = AtRest::new(ring(), Arc::new(|| 1_000));
    let wal = d.0.join("engram.wal");
    let store = open_data_directory(&wal, &ar);
    let (node, blind) = (prefix(1, Kind::NODE), prefix(1, Kind::INDEX_ENTRY));
    let (key, tag) = (row_key(1, 0), row_key(1, 1));
    store.put(&node, &key, StoredValue::Plain(b"SUPERSEDED-salary-100".to_vec())).expect("put");
    store.put(&node, &key, StoredValue::Plain(b"SUPERSEDED-salary-250".to_vec())).expect("put again");
    store.put(&blind, &tag, StoredValue::Plain(Vec::new())).expect("a blind row");
    // A column shred's deletes, and the purge it asks for; then a stop.
    store.delete(&node, &key);
    store.delete(&blind, &tag);
    store.request_history_purge();
    drop(store);

    let store = open_data_directory(&wal, &ar);
    assert!(store.take_history_purge(), "the start after a stop forgot the purge it owed");
    // A pass that took it and never finished — its rewrite failed — leaves
    // it owed to the next start too.
    drop(store);
    let store = open_data_directory(&wal, &ar);
    assert!(store.take_history_purge(), "a purge whose pass never finished was taken for one done");
    purge_data_directory(&store).expect("the deleted rows' records to drop");
    assert!(
        files_holding(&d.0, &[key.clone(), tag.clone()]).is_empty(),
        "the pass left a deleted row's key in the files"
    );
    drop(store);
    let store = open_data_directory(&wal, &ar);
    assert!(!store.take_history_purge(), "the start after the pass asked for it again");
    // A purge asked again while a pass runs outlives that pass's end.
    store.request_history_purge();
    assert!(store.take_history_purge());
    let pass = store.history_purge_pass();
    store.request_history_purge();
    store.history_purge_done(pass);
    drop(store);
    let store = open_data_directory(&wal, &ar);
    assert!(store.take_history_purge(), "a purge asked while a pass ran was lost with that pass's end");
}

/// Flip the first Put of the node row `body` in the log at `wal` to a
/// Delete, and recompute that record's hash and every later one's, as a
/// writer without the keys can: the chain is not keyed. The file keeps its
/// length; its beacons, which are keyed, no longer authenticate.
fn forge_a_delete(wal: &Path, body: &[u8]) {
    use engram_log::{CommitLog, HEADER_LEN, Op, WAL_HEADER_LEN, Wal};
    use std::io::{Seek, SeekFrom, Write};
    let (anchor, entries) = Wal::read(wal).expect("the log reads");
    let mut f = std::fs::OpenOptions::new().write(true).open(wal).expect("the log, for writing");
    let (mut offset, mut prev, mut forged) = (WAL_HEADER_LEN as u64, anchor.prev_hash, false);
    for e in &entries {
        let mut header = e.header;
        let victim = header.realm == Realm(1) && header.kind == Kind::NODE && header.op == Op::Put;
        if !forged && victim && contains(&e.payload, body) {
            header.op = Op::Delete;
            forged = true;
        }
        if forged {
            let hash = CommitLog::chain_hash(&prev, e.seq, &header, &e.payload);
            f.seek(SeekFrom::Start(offset + 8)).expect("seek");
            f.write_all(&header.encode()).expect("the header");
            f.seek(SeekFrom::Start(offset + (8 + HEADER_LEN + 4 + e.payload.len()) as u64)).expect("seek");
            f.write_all(&hash).expect("the hash");
            prev = hash;
        } else {
            prev = e.hash;
        }
        offset += (8 + HEADER_LEN + 4 + e.payload.len() + 32) as u64;
    }
    f.sync_all().expect("sync");
    assert!(forged, "the premise: the log holds the row's Put");
    assert!(
        matches!(CommitLog::verify_entries(&Wal::read(wal).expect("the forged log reads").1), engram_log::ChainVerify::Intact { .. }),
        "the premise: the forged log's chain checks out, as the store's own would"
    );
}

/// A log a writer without the keys changed is refused by the purge, never
/// rewritten under new beacons (the lane review of NEW-8+L10). The log's
/// chain is unkeyed: a writer who can change the file flips a row's Put to
/// a Delete and recomputes every hash from it on, and the file reads back
/// as whole. Only the store's own head says it is not the log the store
/// wrote: a rewrite of it would cover the forged record with fresh keyed
/// beacons, and the next start would delete the row.
#[test]
fn a_log_a_keyless_writer_changed_is_not_rewritten_under_new_beacons() {
    const REFUSED: &str = "store.log rewrites refused: the file is not the store's log";
    let d = Dir::new("data-dir-forged");
    let ar = AtRest::new(ring(), Arc::new(|| 1_000));
    let wal = d.0.join("engram.wal");
    let store = open_data_directory(&wal, &ar);
    let victims = write(&store, 1, 0, 10);
    write(&store, 2, 0, 10);
    ar.shred(Realm(2)).expect("shred realm 2");
    store.drop_realm_rows(Realm(2));
    store.seal();
    store.compact_all();
    forge_a_delete(&wal, &victims[3]);
    let bytes = std::fs::read(&wal).expect("the log");

    let (refused, trace) = engram_observe::with_trace(|| store.purge_log_history());
    let refused = refused.expect_err("a log a keyless writer changed was rewritten");
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData, "{refused}");
    assert!(refused.to_string().contains(&wal.display().to_string()), "the refusal names no file: {refused}");
    assert_eq!(std::fs::read(&wal).expect("the log"), bytes, "a refused rewrite changed the log");
    assert!(!wal.with_extension("wal.rewriting").exists(), "a refused rewrite left its successor beside the log");
    assert_eq!(trace.counters().get(REFUSED).copied(), Some(1), "{:?}", trace.counters());
    assert_eq!(rows(&store, 1), 20, "the store still serves the row the forged record deletes");
}

/// A compaction that runs beside a purge of a data directory's log retires
/// nothing the rewrite then leaves out beneath a floor that does not say so
/// (the lane review of NEW-8+L10). The library's `Admin::compact` and the C
/// interface's compact run on their caller's thread, beside the maintenance
/// thread's purge. One that retired a version while the rewrite decided
/// what to keep left it out of the log while the header said the lower
/// floor read before; after a restart, a view between the two read from a
/// history with that version missing.
#[test]
fn a_compaction_beside_a_purge_of_the_log_leaves_no_view_above_its_floor_short() {
    let d = Dir::new("data-dir-floor");
    let ar = AtRest::new(ring(), Arc::new(|| 1_000));
    let wal = d.0.join("engram.wal");
    let store = open_data_directory(&wal, &ar);
    let node = prefix(1, Kind::NODE);
    let key = row_key(1, 0);
    write(&store, 2, 0, 10);
    store.put(&node, &key, StoredValue::Plain(b"first".to_vec())).expect("put");
    let at_first = store.now_ts();
    // A reader pinned at the first version holds the purge's compaction to it.
    let pinned = store.as_of(at_first).expect("a view at the first version");
    store.put(&node, &key, StoredValue::Plain(b"second".to_vec())).expect("put again");
    ar.shred(Realm(2)).expect("shred realm 2");
    store.drop_realm_rows(Realm(2));
    store.seal();
    store.compact_all();
    drop(pinned);
    assert!(store.view_floor() <= at_first, "the premise: a view at the first version is above the floor");
    assert_eq!(store.get_at(&node, &key, at_first), Some(b"first".to_vec()), "the premise: the first version is held");

    // A compaction beside the purge, from another thread: with nothing
    // pinned now, it retires the first version.
    let (ran_tx, ran) = std::sync::mpsc::channel::<()>();
    {
        let beside = store.clone();
        store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
            if phase != "log rewrite begun" {
                return;
            }
            let (s, tx) = (beside.clone(), ran_tx.clone());
            std::thread::spawn(move || {
                s.compact_all();
                let _ = tx.send(());
            });
            // Time for it to run, unless the purge holds compactions off.
            std::thread::sleep(std::time::Duration::from_millis(500));
        })));
    }
    store.purge_log_history().expect("the log is rewritten").expect("the realm's records to drop");
    store.set_phase_hook(None);
    ran.recv_timeout(std::time::Duration::from_secs(30)).expect("the compaction beside the purge ran");
    drop(store);

    // Every view the log's floor admits is answered from a whole history.
    let store = open_data_directory(&wal, &ar);
    if let Ok(view) = store.as_of(at_first) {
        assert_eq!(
            view.get(&node, &key),
            Some(b"first".to_vec()),
            "a view above the log's history floor, {}, read a history the rewrite left a version out of",
            store.view_floor()
        );
    }
}

/// A purge of a data directory's log tells the phase hook where its second
/// phase begins and ends: `log rewrite's bulk synced` before it asks for the
/// group-commit mutex and the log latch, and `log rewrite installed` once it
/// has let both go — the two a measurement brackets the phase writers wait
/// for with (`purgecost`, engram-bench; ledger L-814). Each is told with no
/// latch held, as the hook's every phase is: at each, another thread's write
/// and its group-commit sync complete.
#[test]
fn a_purge_tells_the_phase_writers_wait_for_with_no_latch_held() {
    let d = Dir::new("data-dir-phases");
    let ar = AtRest::new(ring(), Arc::new(|| 1_000));
    let store = open_data_directory(&d.0.join("engram.wal"), &ar);
    store.set_group_commit(true);
    let node = prefix(1, Kind::NODE);
    for i in 0..20 {
        let k = row_key(1, i);
        store.put(&node, &k, StoredValue::Plain(b"first".to_vec())).expect("put");
        store.put(&node, &k, StoredValue::Plain(b"second".to_vec())).expect("put again");
    }
    store.sync_pending().expect("sync");
    let heard: Arc<std::sync::Mutex<Vec<&'static str>>> = Arc::default();
    let synced_beside: Arc<AtomicUsize> = Arc::default();
    let next = Arc::new(AtomicU64::new(100));
    {
        let (heard, synced_beside, next, beside) =
            (Arc::clone(&heard), Arc::clone(&synced_beside), Arc::clone(&next), store.clone());
        store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
            heard.lock().unwrap_or_else(|e| e.into_inner()).push(phase);
            if phase == "log rewrite begun" {
                return;
            }
            let (s, i) = (beside.clone(), next.fetch_add(1, Ordering::Relaxed));
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let k = row_key(1, u32::try_from(i).expect("small"));
                let _ = s.put(&prefix(1, Kind::NODE), &k, StoredValue::Plain(b"beside".to_vec()));
                let _ = tx.send(s.sync_pending().is_ok());
            });
            if rx.recv_timeout(std::time::Duration::from_secs(10)) == Ok(true) {
                synced_beside.fetch_add(1, Ordering::Relaxed);
            }
        })));
    }
    let purge = purge_data_directory(&store).expect("the superseded versions to drop");
    store.set_phase_hook(None);
    assert!(purge.dropped >= 20, "{purge:?}");
    assert_eq!(
        *heard.lock().unwrap_or_else(|e| e.into_inner()),
        ["log rewrite begun", "log rewrite's bulk synced", "log rewrite installed"],
        "the purge's phases, in order"
    );
    assert_eq!(
        synced_beside.load(Ordering::Relaxed),
        2,
        "a write beside the purge did not sync at a phase the hook was told: a latch was held there"
    );
}
