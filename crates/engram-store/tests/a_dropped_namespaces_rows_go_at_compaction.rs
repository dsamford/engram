#![allow(clippy::disallowed_methods)]
//! `DROP NAMESPACE`'s range tombstone (remediation plan NEW-3, in the shape
//! of L10's for a shred): once a namespace is dropped, compaction drops every
//! version of every row of its graph — its sealed values, which open for no
//! one already, and its structural rows (adjacency, label membership), which
//! hold no value to seal and would otherwise keep the graph's topology and
//! row keys on disk for as long as the directory lives. The sibling
//! namespace of the same realm loses nothing.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{AtRest, Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-dropped-ns-rows-{tag}-{}-{}",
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

/// The realm both graphs belong to: one realm key, two namespaces.
const REALM: Realm = Realm(1);
/// The namespace that is dropped.
const DROPPED: Namespace = Namespace(2);
/// Its sibling, which keeps everything.
const KEPT: Namespace = Namespace(1);

fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [3; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

fn prefix(ns: Namespace, kind: Kind) -> KeyPrefix {
    KeyPrefix {
        realm: REALM,
        namespace: ns,
        kind,
        partition: Partition(1),
    }
}

/// A row key no file holds by accident: the namespace and the row in it.
fn row_key(ns: Namespace, i: u32) -> Vec<u8> {
    let mut k = format!("ROWKEY-ns{}-", ns.0).into_bytes();
    k.extend_from_slice(blake3::hash(&[ns.0.to_le_bytes(), i.to_le_bytes()].concat()).to_hex()[..24].as_bytes());
    k
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Every file under `dir` holding any of `needles` — its segments, and its
/// write-ahead log.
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

/// Rows `from..to` of namespace `ns`: a sealed value under each node key,
/// and a structural row — an empty value, sealed by nothing — under an
/// adjacency key of the same name.
fn write(store: &Store, ns: Namespace, from: u32, to: u32) -> Vec<Vec<u8>> {
    let mut keys = Vec::new();
    for i in from..to {
        let k = row_key(ns, i);
        store
            .put(&prefix(ns, Kind::NODE), &k, StoredValue::Plain(format!("value {i}").into_bytes()))
            .expect("put");
        store
            .put(&prefix(ns, Kind::ADJACENCY), &k, StoredValue::Plain(Vec::new()))
            .expect("structural");
        keys.push(k);
    }
    keys
}

fn rows(store: &Store, ns: Namespace) -> usize {
    store.scan_body_prefix(&prefix(ns, Kind::NODE), b"").len()
        + store.scan_body_prefix(&prefix(ns, Kind::ADJACENCY), b"").len()
}

/// A paged directory with its log: the namespace's key dropped, a
/// compaction leaves none of its rows in any file, its sibling keeps every
/// one, and a restart keeps the drop — from the key ring, which records it.
#[test]
fn a_dropped_namespaces_rows_are_dropped_at_compaction() {
    let d = Dir::new("paged");
    let ring = ring();
    let ar = AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000));
    let open = || {
        Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), Some(Arc::clone(&ar)))
            .expect("open paged with its WAL")
    };
    let (store, cache) = open();
    let mut dropped = write(&store, DROPPED, 0, 30);
    let kept = write(&store, KEPT, 0, 30);
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
    dropped.extend(write(&store, DROPPED, 30, 40));
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill again");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint again");
    assert!(
        files_holding(&d.0, &dropped).iter().any(|f| f.ends_with(".seg")),
        "the control: before the drop the namespace's row keys are in its segments"
    );

    ar.drop_namespace(REALM, DROPPED, &[]).expect("drop namespace 2");
    store.compact_paged_to_dir(&d.0, &cache).expect("compact");

    assert_eq!(
        files_holding(&d.0, &dropped),
        Vec::<String>::new(),
        "a file still holds a row of the dropped namespace after compaction"
    );
    assert_eq!(rows(&store, DROPPED), 0, "a structural row of the dropped namespace is still served");
    assert_eq!(rows(&store, KEPT), 60, "the sibling namespace lost rows");
    assert!(
        files_holding(&d.0, &kept).iter().any(|f| f.ends_with(".seg")),
        "the scan finds what it looks for: the sibling's row keys are on disk"
    );
    drop(store);

    // And after a restart, where the drop comes from the key ring itself.
    let (store, _) = open();
    assert_eq!(rows(&store, DROPPED), 0);
    assert_eq!(rows(&store, KEPT), 60);
    assert!(
        store.namespaces_dropped().contains(&(REALM, DROPPED)),
        "the ring's drop is the range tombstone"
    );
}

/// A resident store compacts a young run and keeps a dominant base: a base
/// holding a dropped namespace's rows is merged too, so nothing of it is
/// kept.
#[test]
fn a_dropped_namespaces_rows_leave_a_resident_base_at_compaction() {
    let ring = ring();
    let ar = AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000));
    let store = Store::with_at_rest(Arc::clone(&ar));
    write(&store, DROPPED, 0, 100);
    write(&store, KEPT, 0, 100);
    store.seal();
    // A small young segment above a base more than twice its size.
    write(&store, KEPT, 100, 101);
    store.seal();
    assert_eq!(rows(&store, DROPPED), 200, "the control: the namespace's rows are served before the drop");
    ar.drop_namespace(REALM, DROPPED, &[]).expect("drop");
    let (retired, dropped) = store.compact();
    assert!(retired >= 200 && dropped >= 200, "the namespace's rows were retired: {retired} versions, {dropped} keys");
    assert_eq!(rows(&store, DROPPED), 0, "a structural row of the dropped namespace survived compaction");
    assert_eq!(rows(&store, KEPT), 202, "the sibling namespace lost rows");
    assert_eq!(store.segment_count(), 1, "the base was merged with the young run");
    // Nothing left to drop: the next compaction keeps the base tier again.
    write(&store, KEPT, 101, 102);
    store.seal();
    store.compact();
    assert_eq!(rows(&store, KEPT), 204);
}

/// The range tombstone on its own, in a store with no keys: queued, it drops
/// the namespace's rows at the next compaction, and nothing before it.
#[test]
fn a_queued_range_tombstone_drops_a_namespaces_rows_in_a_store_without_keys() {
    let store = Store::new();
    write(&store, DROPPED, 0, 10);
    write(&store, KEPT, 0, 10);
    store.seal();
    store.drop_namespace_rows(REALM, DROPPED);
    assert!(store.namespaces_dropped().contains(&(REALM, DROPPED)));
    assert_eq!(rows(&store, DROPPED), 20, "the drop happens at compaction, not before");
    store.compact();
    assert_eq!(rows(&store, DROPPED), 0);
    assert_eq!(rows(&store, KEPT), 20);
}

/// The history purge a drop asks for, as the server's maintenance runs it —
/// a seal, a spill and a checkpoint of the log, then a compaction of every
/// segment: the namespace's rows leave every segment and the log, those in
/// the tail when it was dropped included, and the sibling keeps every row.
#[test]
fn a_dropped_namespaces_rows_leave_every_file_at_the_purge_its_drop_asks_for() {
    let d = Dir::new("purge");
    let ring = ring();
    let ar = AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000));
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), Some(Arc::clone(&ar)))
            .expect("open paged with its WAL");
    let mut dropped = write(&store, DROPPED, 0, 20);
    write(&store, KEPT, 0, 20);
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
    // Rows in the tail, which the log holds, when the namespace is dropped.
    dropped.extend(write(&store, DROPPED, 20, 25));
    let in_the_log = write(&store, KEPT, 20, 25);
    assert!(
        files_holding(&d.0, &dropped[20..]).iter().any(|f| f.ends_with(".wal")),
        "the control: the tail's rows are in the log"
    );

    ar.drop_namespace(REALM, DROPPED, &[]).expect("drop");
    store.drop_namespace_rows(REALM, DROPPED);
    assert!(store.take_history_purge(), "a drop whose rows are held asks for a purge");
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
    store.compact_paged_purging(&d.0, &cache, None).expect("purge");

    assert_eq!(
        files_holding(&d.0, &dropped),
        Vec::<String>::new(),
        "a file still holds a row of the dropped namespace after the purge"
    );
    assert_eq!(rows(&store, DROPPED), 0);
    assert_eq!(rows(&store, KEPT), 50, "the sibling namespace lost rows");
    assert!(!files_holding(&d.0, &in_the_log).is_empty(), "the sibling's rows from the tail are on disk");
}
