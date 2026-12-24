#![allow(clippy::disallowed_methods)]
//! Encryption at rest (security milestone §6.4), at the store: every value is
//! sealed where it crosses to disk — the WAL and every segment file — and
//! opened where it comes back, so no file holds a plaintext value while every
//! read answers exactly as a store without encryption does.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::{
    KeyEpoch, KeyId, KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng,
};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{AtRest, AtRestError, RecoverError, Replica, Store, StoreError, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-atrest-{tag}-{}-{}",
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

/// A key ring whose table outlives any one store over it, as a keystore's
/// does across restarts.
fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    let mut root = [0u8; 32];
    root[0] = 9;
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, root)], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

fn at_rest(ring: &Arc<KeyRing>) -> Arc<AtRest> {
    AtRest::new(Arc::clone(ring), Arc::new(|| 1_000))
}

fn prefix(realm: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

/// A high-entropy token that cannot occur by accident, and its first 16 bytes
/// — a value split across a block boundary still leaves those whole.
fn marker(i: u32) -> Vec<u8> {
    let mut m = b"MARKER-".to_vec();
    m.extend_from_slice(blake3::hash(&i.to_le_bytes()).to_hex().as_bytes());
    m
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Every file under `dir` in which any marker, or its 16-byte prefix, occurs.
fn files_holding(dir: &Path, markers: &[Vec<u8>]) -> Vec<String> {
    let mut hits = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let p = entry.expect("entry").path();
        if !p.is_file() {
            continue;
        }
        let bytes = std::fs::read(&p).expect("read");
        if markers.iter().any(|m| contains(&bytes, m) || contains(&bytes, &m[..16])) {
            hits.push(p.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    hits
}

/// Write, seal, spill, write more, compact and checkpoint: every way a value
/// reaches disk. Returns the markers written.
fn exercise(store: &Store, dir: &Path, cache: &Arc<engram_store::paged::BlockCache>) -> Vec<Vec<u8>> {
    let mut markers = Vec::new();
    for i in 0..40u32 {
        let m = marker(i);
        store
            .put(&prefix(1 + i % 2), &i.to_be_bytes(), StoredValue::Plain(m.clone()))
            .expect("put");
        markers.push(m);
    }
    // An index row: an empty value, which holds nothing to seal.
    store
        .put(&prefix(1), b"index-row", StoredValue::Plain(Vec::new()))
        .expect("empty");
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    for i in 40..60u32 {
        let m = marker(i);
        let mut t = store.begin();
        t.put(&prefix(1), &i.to_be_bytes(), StoredValue::Plain(m.clone()))
            .expect("buffer");
        t.commit().expect("commit");
        markers.push(m);
    }
    store.seal();
    store.spill_sealed_into(dir, cache).expect("spill again");
    store.compact_paged_to_dir(dir, cache).expect("compact");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
    // And a write left in the WAL only.
    let m = marker(999);
    store
        .put(&prefix(2), b"wal-only", StoredValue::Plain(m.clone()))
        .expect("put");
    markers.push(m);
    markers
}

fn open(dir: &Path, at_rest: Option<Arc<AtRest>>) -> (Store, Arc<engram_store::paged::BlockCache>) {
    Store::open_paged_dir_with_wal_with(dir, 1 << 20, &dir.join("engram.wal"), at_rest)
        .expect("open paged with its WAL")
}

#[test]
fn no_file_a_sealed_store_writes_holds_a_plaintext_value_and_the_control_does() {
    // The CONTROL first: the same workload without encryption must leave the
    // markers on disk, or finding none below proves nothing.
    let plain = Dir::new("control");
    let (store, cache) = open(&plain.0, None);
    let markers = exercise(&store, &plain.0, &cache);
    drop(store);
    let control = files_holding(&plain.0, &markers);
    assert!(
        control.iter().any(|f| f.ends_with(".seg")) && control.iter().any(|f| f.ends_with(".wal")),
        "the control was not found in both a segment and the WAL, so this gate proves nothing: {control:?}"
    );

    let sealed = Dir::new("sealed");
    let ring = ring();
    let (store, cache) = open(&sealed.0, Some(at_rest(&ring)));
    let markers = exercise(&store, &sealed.0, &cache);
    drop(store);
    assert_eq!(files_holding(&sealed.0, &markers), Vec::<String>::new());
    // The scan itself can find what it looks for: an unsealed copy of one
    // marker, planted beside the sealed files, is found.
    std::fs::write(sealed.0.join("planted.bin"), &markers[3]).expect("plant");
    assert_eq!(files_holding(&sealed.0, &markers), vec!["planted.bin".to_string()]);
}

#[test]
fn a_sealed_store_answers_exactly_as_a_plain_one_before_and_after_a_restart() {
    let (a, b) = (Dir::new("same-a"), Dir::new("same-b"));
    let ring = ring();
    let (plain, pc) = open(&a.0, None);
    let (sealed, sc) = open(&b.0, Some(at_rest(&ring)));
    exercise(&plain, &a.0, &pc);
    exercise(&sealed, &b.0, &sc);
    let reads = |s: &Store| {
        let mut out = Vec::new();
        for r in [1, 2] {
            out.push(s.scan_body_prefix(&prefix(r), b""));
            let mut spans = Vec::new();
            s.for_each_span(&prefix(r), b"", s.now_ts(), &mut |k, v| {
                spans.push((k.to_vec(), v.to_vec()));
                true
            });
            out.push(spans);
        }
        out.push(vec![(b"x".to_vec(), s.get(&prefix(2), b"wal-only").unwrap_or_default())]);
        out.push(vec![(b"y".to_vec(), s.get(&prefix(1), &7u32.to_be_bytes()).unwrap_or_default())]);
        out
    };
    let before = reads(&plain);
    assert_eq!(reads(&sealed), before, "sealing changed an answer");
    drop((plain, sealed));
    let (plain, _) = open(&a.0, None);
    let (sealed, _) = open(&b.0, Some(at_rest(&ring)));
    assert_eq!(reads(&plain), before);
    assert_eq!(reads(&sealed), before, "a sealed store read back from disk changed an answer");
}

#[test]
fn a_sealed_store_opened_without_its_keys_refuses_rather_than_answering_from_ciphertext() {
    let d = Dir::new("nokeys");
    let ring = ring();
    let (store, cache) = open(&d.0, Some(at_rest(&ring)));
    exercise(&store, &d.0, &cache);
    drop(store);
    match Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), None) {
        Err(e) => assert!(e.to_string().contains("sealed at rest"), "{e}"),
        Ok(_) => panic!("a WAL of sealed values replayed with no keys"),
    }
    // The segments alone, without their WAL, are refused at the open: every
    // hash in them is keyed by the store's integrity key (remediation plan
    // NEW-4), which a store without keys does not hold, so nothing of them —
    // not a structural row, not a sealed value's ciphertext — is read. (Before
    // the hashes were keyed, the open succeeded and a read of a sealed value
    // was refused at the read.)
    match Store::open_paged_dir(&d.0, 1 << 20) {
        Err(e) => assert!(e.to_string().contains("sealed at rest"), "{e}"),
        Ok((segs, _)) => {
            let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                segs.get(&prefix(1), &2u32.to_be_bytes())
            }));
            panic!("a sealed store's segments opened without its keys (a read of a sealed value: {read:?})");
        }
    }
}

#[test]
fn a_shredded_realm_reads_as_absent_refuses_writes_and_leaves_its_neighbour_untouched() {
    let d = Dir::new("shred");
    let ring = ring();
    let ar = at_rest(&ring);
    let (store, cache) = open(&d.0, Some(Arc::clone(&ar)));
    exercise(&store, &d.0, &cache);
    drop(store);
    ar.shred(Realm(2)).expect("shred realm 2");
    let (store, _) = open(&d.0, Some(Arc::clone(&ar)));
    assert!(store.scan_body_prefix(&prefix(2), b"").is_empty(), "a shredded realm's values opened");
    assert_eq!(store.get(&prefix(2), b"wal-only"), None, "a shredded value replayed from the WAL");
    assert_eq!(store.scan_body_prefix(&prefix(1), b"").len(), 41, "the neighbour realm lost values");
    match store.put(&prefix(2), b"after", StoredValue::Plain(b"new".to_vec())) {
        Err(StoreError::AtRest(AtRestError::Shredded(_))) => {}
        other => panic!("a write to a shredded realm was not refused: {other:?}"),
    }
}

#[test]
fn a_rotation_reaches_old_values_when_compaction_rewrites_them() {
    let d = Dir::new("rotate");
    let ring = ring();
    let ar = at_rest(&ring);
    let (store, cache) = open(&d.0, Some(Arc::clone(&ar)));
    for i in 0..30u32 {
        store
            .put(&prefix(1), &i.to_be_bytes(), StoredValue::Plain(marker(i)))
            .expect("put");
    }
    store.seal();
    store.spill_sealed_into(&d.0, &cache).expect("spill under epoch 1");
    assert_eq!(ar.rotate(Realm(1)).expect("rotate"), KeyEpoch(2));
    store.put(&prefix(1), b"new", StoredValue::Plain(b"epoch two".to_vec())).expect("put");
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
    store.compact_paged_to_dir(&d.0, &cache).expect("compact");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
    drop(store);
    // Epoch 1 destroyed: had compaction not re-sealed, every old value would
    // now be shredded.
    ring.destroy(KeyId::new(Realm(1), KeyEpoch(1)), 2_000).expect("destroy epoch 1");
    ar.keys_changed();
    let (store, _) = open(&d.0, Some(ar));
    for i in 0..30u32 {
        assert_eq!(store.get(&prefix(1), &i.to_be_bytes()), Some(marker(i)), "value {i}");
    }
    assert_eq!(store.get(&prefix(1), b"new"), Some(b"epoch two".to_vec()));
}

#[test]
fn a_replica_with_no_keys_applies_and_verifies_a_sealed_stream_it_cannot_read() {
    let ring = ring();
    let primary = Store::with_at_rest(at_rest(&ring));
    for i in 0..10u32 {
        primary
            .put(&prefix(1), &i.to_be_bytes(), StoredValue::Plain(marker(i)))
            .expect("put");
    }
    let stream = primary.log_tail(0);
    assert!(
        stream.iter().all(|e| !contains(&e.payload, b"MARKER-")),
        "a log entry carries a plaintext value"
    );
    let mut replica = Replica::new();
    replica.apply(&stream).expect("a keyless replica applies the sealed stream");
    assert_eq!(
        engram_log::CommitLog::verify_entries(&replica.store().log_tail(0)),
        engram_log::CommitLog::verify_entries(&stream),
        "the replica's chain is the primary's"
    );
    let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        replica.store().get(&prefix(1), &3u32.to_be_bytes())
    }));
    assert!(read.is_err(), "a keyless replica answered a read from ciphertext");
    // The same stream recovers, with the keys, to the primary's answers.
    let restored = Store::recover_with(&stream, Some(at_rest(&ring))).expect("recover with keys");
    assert_eq!(restored.get(&prefix(1), &3u32.to_be_bytes()), Some(marker(3)));
    assert!(matches!(
        Store::recover(&stream).err(),
        Some(RecoverError::SealedWithoutKeys { .. })
    ));
}

/// The change feed reads the commit log through the reading work's key view
/// (remediation plan A5, under NEW-1): a sealed value of a coordinate the view
/// names opens; one of any other coordinate is refused, and nothing of it is
/// opened. What the log holds is the envelope, never the value.
#[test]
fn a_logged_value_opens_only_inside_the_key_view() {
    use engram_store::{KeyView, with_key_view};
    let ring = ring();
    let store = Store::with_at_rest(at_rest(&ring));
    store.put(&prefix(1), b"row", StoredValue::Plain(b"the-value".to_vec())).expect("put");
    let e = store.log_range(0, store.log_len()).pop().expect("an entry");
    let (_, raw) = Store::log_entry_parts(&e).expect("a store payload");
    assert!(raw.is_some_and(|r| !r.windows(9).any(|w| w == b"the-value")), "the log holds the envelope");
    let opened = |store: &Store| store.log_entry_opened(&e).map(|p| p.and_then(|(_, v)| v));
    assert_eq!(opened(&store).expect("no view: opens").as_deref(), Some(&b"the-value"[..]));
    with_key_view(KeyView::statement((Realm(1), Namespace(1)), &[]), || {
        assert_eq!(opened(&store).expect("inside the view").as_deref(), Some(&b"the-value"[..]));
    });
    with_key_view(KeyView::statement((Realm(2), Namespace(1)), &[]), || match opened(&store) {
        Err(StoreError::OutsideView { realm, .. }) => assert_eq!(realm, Realm(1)),
        other => panic!("a value outside the view was not refused: {other:?}"),
    });
}
