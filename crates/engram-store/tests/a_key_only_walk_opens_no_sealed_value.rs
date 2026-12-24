#![allow(clippy::disallowed_methods)]
//! A walk of a span that reads no value — a count, a derived structure's
//! rebuild ([`Store::count_at`], [`Store::for_each_key_span`]) — decides
//! whether each row is live without opening its value (the owner's decision
//! of 2026-10-17, item 28). It opened every sealed value it visited only to
//! learn whether its key had been destroyed: a count over three sealed
//! paged segments and a tail, 320 rows, opened 294 values and returned none.
//!
//! Only where the value is already authenticated without the open: a block
//! of a segment file a store that seals wrote carries a MAC under the
//! store's integrity key over every byte of it, the sealed values included,
//! and a block that fails it is never read; the tail holds what this process
//! wrote, or a log replay its keyed beacons cover. So whether a row is live
//! is whether its key is held and not destroyed, which the key's state says
//! — refused exactly as the open refuses it: a key outside the work's view,
//! or a generation the table never had. A value planted without the key is
//! still refused: the block it is planted in fails its MAC.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::{Trace, with_trace};
use engram_store::{AtRest, Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-keyonly-{tag}-{}-{}",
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
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

fn at_rest(ring: &Arc<KeyRing>) -> Arc<AtRest> {
    AtRest::new(Arc::clone(ring), Arc::new(|| 1_000))
}

fn px(realm: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn opened(t: &Trace) -> u64 {
    t.counters().get("store.values opened at rest").copied().unwrap_or(0)
}

/// Three paged segments sealed at rest, whose rows interleave, and a tail of
/// rows of its own: 300 rows in segments and 20 in the tail, in namespace 1.
fn three_segments_and_a_tail(d: &Dir, ring: &Arc<KeyRing>) -> (Store, Arc<engram_store::paged::BlockCache>) {
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), Some(at_rest(ring))).expect("open");
    for seg in 0..3u32 {
        for i in (seg..300).step_by(3) {
            store.put(&px(1), &i.to_be_bytes(), StoredValue::Plain(format!("row {i}").into_bytes())).expect("put");
        }
        store.seal();
        store.spill_sealed_into(&d.0, &cache).expect("spill");
    }
    for i in 300..320u32 {
        store.put(&px(1), &i.to_be_bytes(), StoredValue::Plain(format!("row {i}").into_bytes())).expect("put");
    }
    assert_eq!((store.segment_count(), store.resident_segment_count()), (3, 0), "three paged segments");
    (store, cache)
}

#[test]
fn a_count_over_sealed_paged_segments_opens_no_value() {
    let d = Dir::new("count");
    let ring = ring();
    let (store, _cache) = three_segments_and_a_tail(&d, &ring);
    let (count, t) = with_trace(|| store.count_at(&px(1), &[], u64::MAX));
    assert_eq!(count, 320, "every live row counted");
    assert_eq!(opened(&t), 0, "a count of 320 rows, 300 sealed in segments, opened {} values", opened(&t));
    let (keys, t) = with_trace(|| {
        let mut n = 0u64;
        store.for_each_key_span(&px(1), &[], u64::MAX, &mut |_| {
            n += 1;
            true
        });
        n
    });
    assert_eq!((keys, opened(&t)), (320, 0), "a key walk opened values");
    // The control: a walk that reads the values opens the sealed ones, each
    // once.
    let (rows, t) = with_trace(|| {
        let mut n = 0u64;
        store.for_each_span(&px(1), &[], u64::MAX, &mut |_, _| {
            n += 1;
            true
        });
        n
    });
    assert_eq!((rows, opened(&t)), (320, 300), "a value walk opens each sealed value once");

    // One paged segment and no tail is walked by a stream of its own: it
    // opens none either.
    store.seal();
    let d2 = Dir::new("stream");
    let (one, cache) =
        Store::open_paged_dir_with_wal_with(&d2.0, 1 << 20, &d2.0.join("engram.wal"), Some(at_rest(&ring))).expect("open");
    for i in 0..300u32 {
        one.put(&px(1), &i.to_be_bytes(), StoredValue::Plain(format!("row {i}").into_bytes())).expect("put");
    }
    one.seal();
    one.spill_sealed_into(&d2.0, &cache).expect("spill");
    let (count, t) = with_trace(|| one.count_at(&px(1), &[], u64::MAX));
    assert_eq!((count, opened(&t)), (300, 0), "a count of one sealed segment opened values");
}

/// Whether a row is live is whether its key is destroyed: a realm whose keys
/// are destroyed counts none of its rows, as a read of them finds none,
/// without a value opened.
#[test]
fn a_row_whose_key_is_destroyed_is_not_counted() {
    let d = Dir::new("shredded");
    let ring = ring();
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), Some(at_rest(&ring))).expect("open");
    for realm in [1, 2] {
        for i in 0..50u32 {
            store.put(&px(realm), &i.to_be_bytes(), StoredValue::Plain(b"held".to_vec())).expect("put");
        }
    }
    store.seal();
    store.spill_sealed_into(&d.0, &cache).expect("spill");
    assert!(ring.destroy_realm(Realm(2), 2_000).expect("shred realm 2") > 0, "realm 2 had keys");
    let (counts, t) = with_trace(|| (store.count_at(&px(1), &[], u64::MAX), store.count_at(&px(2), &[], u64::MAX)));
    assert_eq!(counts, (50, 0), "a row whose key is destroyed was counted live");
    assert_eq!(opened(&t), 0);
    assert_eq!(store.get(&px(2), &1u32.to_be_bytes()), None, "the read finds none of them either");
}

/// The control: a byte of a sealed value changed in a segment file. The
/// block that holds it fails its MAC, so the walk that would count it is
/// refused — loudly, as every read of a damaged block is — and the row is
/// never counted live from an envelope nothing authenticated.
#[test]
fn a_tampered_envelope_is_refused_never_counted() {
    let d = Dir::new("tampered");
    let ring = ring();
    {
        let (store, cache) =
            Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), Some(at_rest(&ring))).expect("open");
        for i in 0..50u32 {
            store.put(&px(1), &i.to_be_bytes(), StoredValue::Plain(b"marked value".to_vec())).expect("put");
        }
        store.seal();
        store.spill_sealed_into(&d.0, &cache).expect("spill");
    }
    let seg = std::fs::read_dir(&d.0)
        .expect("dir")
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "seg"))
        .expect("a segment file");
    let mut bytes = std::fs::read(&seg).expect("read");
    // A byte inside the first data block, past its first row's key.
    bytes[64] ^= 0x01;
    std::fs::write(&seg, &bytes).expect("write");
    let (store, _) =
        Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), Some(at_rest(&ring))).expect("reopen");
    let counted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| store.count_at(&px(1), &[], u64::MAX)));
    let why = match counted {
        Ok(n) => panic!("a count over a tampered block answered {n}"),
        Err(p) => p.downcast_ref::<String>().cloned().unwrap_or_default(),
    };
    assert!(why.contains("tampered"), "refused by name: {why}");
}
