#![allow(clippy::disallowed_methods)]
//! A paged read of a few properties of a wide record opens the chunks that
//! hold them, not the record (ledger L-2338).
//!
//! Encryption at rest sealed each record in one envelope, and a paged
//! segment's projected get opened the envelope, then projected: on a loaded server
//! a bramble averages 330 KB, so reading its `status` decrypted
//! 330 KB, 140 to 190 us a read, and the osprey sweep's 79 probes took
//! 31 ms against Neo4j's 5.2 for the whole statement. Sealed in chunks with
//! its directory, the read opens chunk 0 and the chunks that hold what it
//! wants, and answers those properties alone (`Projected::Columns`).
//!
//! Every store reads such a record whichever way the setting stands: one
//! written with it on is read, whole and projected, by a store opened with
//! it off — what a deployment rolled back to a build that does not write
//! them, but reads them, does.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::{Trace, with_trace};
use engram_store::{AtRest, Projected, PropertyId, Record, Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-chunks-{tag}-{}-{}",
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

fn at_rest(ring: &Arc<KeyRing>, chunked: bool) -> Arc<AtRest> {
    let ar = AtRest::new(Arc::clone(ring), Arc::new(|| 1_000));
    ar.set_seal_wide_records_in_chunks(chunked);
    ar
}

fn px() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn tagged_str(s: &[u8]) -> Vec<u8> {
    let mut out = vec![0x05];
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s);
    out
}

/// Record `n`: thirteen properties, ids 0 to 12, as a bramble
/// holds them: two state blobs of 150 KB (5 and 9) among short strings, its
/// status (7) after the first.
fn record(n: u32) -> Vec<u8> {
    let mut r = Record::new();
    for id in 0..13u32 {
        let v = match id {
            5 | 9 => vec![b'a' + (n % 26) as u8; 150_000],
            7 => format!("status {}", n % 3).into_bytes(),
            _ => format!("field {id} of {n}").into_bytes(),
        };
        r.set(PropertyId(id), tagged_str(&v));
    }
    r.encode()
}

fn want_of(n: u32, want: &[u32]) -> Vec<(u32, Vec<u8>)> {
    let rec = record(n);
    let full = Record::decode(&rec).expect("a record");
    want.iter().filter_map(|id| full.get(PropertyId(*id)).map(|v| (*id, v.to_vec()))).collect()
}

fn count(t: &Trace, k: &str) -> u64 {
    t.counters().get(k).copied().unwrap_or(0)
}

const N: u32 = 24;

fn written(d: &Dir, ring: &Arc<KeyRing>, chunked: bool) -> (Store, Arc<engram_store::paged::BlockCache>) {
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&d.0, 64 << 20, &d.0.join("engram.wal"), Some(at_rest(ring, chunked)))
            .expect("open");
    for n in 0..N {
        store.put(&px(), &n.to_be_bytes(), StoredValue::Plain(record(n))).expect("put");
    }
    // As a server's tick: sealed, spilled, and the log checkpointed behind
    // it, so a store opened over the directory reads the segment, not a
    // replay of the log into its tail.
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
    assert_eq!((store.segment_count(), store.resident_segment_count()), (1, 0), "one paged segment");
    (store, cache)
}

/// The status and the field after it, of each of 24 records of 300 KB in a
/// paged segment sealed in chunks: the properties alone, from a chunk or two
/// each beside chunk 0; and each record whole, as it was written.
#[test]
fn a_few_properties_of_a_wide_record_are_read_from_the_chunks_that_hold_them() {
    let d = Dir::new("on");
    let ring = ring();
    let (store, _cache) = written(&d, &ring, true);
    let (got, t) = with_trace(|| {
        (0..N)
            .map(|n| store.get_projected(&px(), &n.to_be_bytes(), &[7, 8]))
            .collect::<Vec<_>>()
    });
    for (n, g) in got.into_iter().enumerate() {
        let n = n as u32;
        match g {
            Some(Projected::Columns(cols)) => assert_eq!(cols, want_of(n, &[7, 8]), "record {n}"),
            other => panic!("record {n}: not its columns: {:?}", other.map(|_| "a whole record")),
        }
    }
    assert_eq!(count(&t, "store.projected reads served from the chunks they read"), u64::from(N));
    let chunks = count(&t, "crypto.chunks opened");
    assert!(chunks <= u64::from(3 * N), "{chunks} chunks opened for {N} reads of two short properties");
    assert!(
        count(&t, "store.chunks a projected read left sealed") >= u64::from(30 * N),
        "a read left fewer than 30 of its record's 37 chunks sealed: {:?}",
        t.counters()
    );
    for n in 0..N {
        assert_eq!(store.get(&px(), &n.to_be_bytes()), Some(record(n)), "record {n} read whole");
    }
}

/// A projected read of a record sealed in chunks is answered inside its key
/// view and refused outside it, latched in the view, with no chunk opened
/// (security session's review of L-2338).
#[test]
fn a_projected_read_of_a_record_sealed_in_chunks_outside_its_key_view_is_refused() {
    use engram_store::{KeyView, StoreError, with_key_view};
    let d = Dir::new("view");
    let ring = ring();
    let (store, _cache) = written(&d, &ring, true);
    let inside = KeyView::statement((Realm(1), Namespace(1)), &[]);
    with_key_view(Arc::clone(&inside), || {
        match store.get_projected(&px(), &3u32.to_be_bytes(), &[7]) {
            Some(Projected::Columns(cols)) => assert_eq!(cols, want_of(3, &[7])),
            _ => panic!("not read from its chunks inside its view"),
        }
    });
    assert!(inside.refusal().is_none(), "refused inside its view: {:?}", inside.refusal());
    let outside = KeyView::statement((Realm(2), Namespace(1)), &[]);
    let (got, t) = with_trace(|| with_key_view(Arc::clone(&outside), || store.get_projected(&px(), &3u32.to_be_bytes(), &[7])));
    assert!(got.is_none(), "a record outside the view was answered");
    assert!(
        matches!(outside.refusal(), Some(StoreError::OutsideView { realm, .. }) if realm == Realm(1)),
        "the refusal was not latched as outside the view: {:?}",
        outside.refusal()
    );
    assert_eq!(count(&t, "crypto.chunks opened"), 0, "a chunk was opened outside the view");
}

/// A store opened with the setting off reads a segment written with it on,
/// whole and projected; and with it off from the start, a projected read is
/// the whole record, as before.
#[test]
fn a_store_that_does_not_seal_in_chunks_reads_one_that_did() {
    let d = Dir::new("reopen");
    let ring = ring();
    {
        let (store, _cache) = written(&d, &ring, true);
        drop(store);
    }
    let (store, _cache) =
        Store::open_paged_dir_with_wal_with(&d.0, 64 << 20, &d.0.join("engram.wal"), Some(at_rest(&ring, false)))
            .expect("reopen");
    for n in 0..N {
        match store.get_projected(&px(), &n.to_be_bytes(), &[7]) {
            Some(Projected::Columns(cols)) => assert_eq!(cols, want_of(n, &[7]), "record {n}"),
            _ => panic!("record {n}: not read from its chunks"),
        }
        assert_eq!(store.get(&px(), &n.to_be_bytes()), Some(record(n)), "record {n} read whole");
    }

    let off = Dir::new("off");
    let (store, _cache) = written(&off, &ring, false);
    let (got, t) = with_trace(|| store.get_projected(&px(), &3u32.to_be_bytes(), &[7]));
    assert!(matches!(got, Some(Projected::Record(ref r)) if *r == record(3)), "the premise: one envelope, read whole");
    assert_eq!(count(&t, "store.projected reads served from the chunks they read"), 0);
}
