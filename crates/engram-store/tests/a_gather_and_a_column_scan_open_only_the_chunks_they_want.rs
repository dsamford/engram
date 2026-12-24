#![allow(clippy::disallowed_methods)]
//! A run of point reads projected to a few properties, and a column scan, open only the chunks of a wide record that
//! hold what they want (ledger L-2363).
//!
//! L-2338 sealed a wide record in chunks and let a single projected get open only its properties' chunks; but a
//! gather (`Store::get_many_with`, a column's build, fold or population read) and a column scan
//! (`Store::scan_column_each` and the rest of the streamed pass) opened every record whole. A loaded server's
//! bramble listings read `status`, `errors` and `context` of 92k brambles that way, each with its
//! `results` (19 KB on average, up to 86 MB). Here 24 records of 300 KB in a paged segment sealed in chunks are read
//! by `get_many_projected_with` and by a column scan: each answers what the record holds, from a chunk or two beside
//! the directory's; and a store that seals in one envelope answers the same, whole.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::{Trace, with_trace};
use engram_store::{AtRest, Gathered, PropertyId, Record, Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-gather-chunks-{tag}-{}-{}",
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
        Arc::new(LocalCustodian::new(vec![(1, [7; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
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

/// Record `n`: thirteen properties, ids 0 to 12, two state blobs of 150 KB (5 and 9) among short strings; record 4
/// lacks property 8.
fn record(n: u32) -> Vec<u8> {
    let mut r = Record::new();
    for id in 0..13u32 {
        if id == 8 && n == 4 {
            continue;
        }
        let v = match id {
            5 | 9 => vec![b'a' + (n % 26) as u8; 150_000],
            7 => format!("status {}", n % 3).into_bytes(),
            _ => format!("field {id} of {n}").into_bytes(),
        };
        r.set(PropertyId(id), tagged_str(&v));
    }
    r.encode()
}

fn prop_of(n: u32, id: u32) -> Option<Vec<u8>> {
    Record::decode(&record(n)).expect("a record").get(PropertyId(id)).map(<[u8]>::to_vec)
}

fn count(t: &Trace, k: &str) -> u64 {
    t.counters().get(k).copied().unwrap_or(0)
}

const N: u32 = 24;

fn written(d: &Dir, ring: &Arc<KeyRing>, chunked: bool) -> Store {
    let ar = AtRest::new(Arc::clone(ring), Arc::new(|| 1_000));
    ar.set_seal_wide_records_in_chunks(chunked);
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&d.0, 64 << 20, &d.0.join("engram.wal"), Some(ar)).expect("open");
    for n in 0..N {
        store.put(&px(), &n.to_be_bytes(), StoredValue::Plain(record(n))).expect("put");
    }
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
    assert_eq!((store.segment_count(), store.resident_segment_count()), (1, 0), "one paged segment");
    store
}

/// A record's properties, `(property id, tagged value)` ascending by id.
type Props = Vec<(u32, Vec<u8>)>;

/// What a gather of properties 7 and 8 answers for each record, whichever form it came in.
fn gathered(store: &Store) -> (Vec<Props>, u64) {
    let mut out = vec![Vec::new(); N as usize];
    let mut columns = 0u64;
    store.get_many_projected_with(&px(), (0..N).map(u32::to_be_bytes), &[7, 8], |i, g| match g {
        Gathered::Columns(cols) => {
            columns += 1;
            out[i] = cols.to_vec();
        }
        Gathered::Record(bytes) => {
            let rec = Record::decode(bytes).expect("a record");
            out[i] = [7u32, 8].iter().filter_map(|id| rec.get(PropertyId(*id)).map(|v| (*id, v.to_vec()))).collect();
        }
    });
    (out, columns)
}

fn want() -> Vec<Props> {
    (0..N).map(|n| [7u32, 8].iter().filter_map(|id| prop_of(n, *id).map(|v| (*id, v))).collect()).collect()
}

#[test]
fn a_projected_gather_opens_only_the_chunks_of_its_properties_and_answers_as_whole_records_do() {
    let ring = ring();
    let (on, off) = (Dir::new("on"), Dir::new("off"));
    let chunked = written(&on, &ring, true);
    let whole = written(&off, &ring, false);
    let ((got, columns), t) = with_trace(|| gathered(&chunked));
    assert_eq!(got, want(), "the chunked store's gather");
    assert_eq!(columns, u64::from(N), "every record came as its columns");
    assert_eq!(count(&t, "store.projected gather opened only the chunks that hold its properties"), u64::from(N));
    let opened = count(&t, "crypto.chunks opened");
    assert!(opened <= u64::from(3 * N), "{opened} chunks opened for {N} gathers of two short properties");
    let ((got, columns), t) = with_trace(|| gathered(&whole));
    assert_eq!(got, want(), "the one-envelope store's gather");
    assert_eq!(columns, 0, "a record sealed in one envelope comes whole");
    assert_eq!(count(&t, "store.projected gather opened only the chunks that hold its properties"), 0);
    // The unprojected run is what it was: every record whole.
    let mut records = vec![Vec::new(); N as usize];
    chunked.get_many_with(&px(), (0..N).map(u32::to_be_bytes), |i, b| records[i] = b.to_vec());
    assert!(records.iter().enumerate().all(|(n, r)| *r == record(n as u32)), "get_many_with read a record otherwise");
}

#[test]
fn a_column_scan_opens_only_the_chunk_of_its_column() {
    let ring = ring();
    let (on, off) = (Dir::new("scan-on"), Dir::new("scan-off"));
    let chunked = written(&on, &ring, true);
    let whole = written(&off, &ring, false);
    let scan = |store: &Store, prop: u32| {
        let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        assert!(store.scan_column_each(&px(), &[], prop, u64::MAX, &mut |_| true, &mut |k, v| {
            out.push((k.to_vec(), v.to_vec()));
        }));
        out
    };
    for prop in [7u32, 8] {
        let want: Vec<(Vec<u8>, Vec<u8>)> =
            (0..N).filter_map(|n| prop_of(n, prop).map(|v| (n.to_be_bytes().to_vec(), v))).collect();
        let (got, t) = with_trace(|| scan(&chunked, prop));
        assert_eq!(got, want, "the chunked store's scan of {prop}");
        assert_eq!(count(&t, "store.column scan opened only the chunk that holds its column"), u64::from(N));
        let opened = count(&t, "crypto.chunks opened");
        assert!(opened <= u64::from(2 * N), "{opened} chunks opened scanning {N} records' property {prop}");
        assert_eq!(scan(&whole, prop), want, "the one-envelope store's scan of {prop}");
    }
}
