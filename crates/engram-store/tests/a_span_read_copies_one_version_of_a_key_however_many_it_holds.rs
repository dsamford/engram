#![allow(clippy::disallowed_methods)]
//! A span read copies one version of a key, however many versions the key
//! holds (ledger L-2460).
//!
//! The span walk and the column scan build each window of a store that pages
//! from copies: a paged segment's rows in the window, and the write tail's.
//! A read at a point in time takes one version of a key from each source,
//! the newest at or below its point, and each source's copy holds, of each
//! key, that one version; `store.span versions copied` counts them. Here a
//! key rewritten twenty thousand times, sealed and spilled beside fifty keys
//! of one version each, is read by a column scan and by a span walk: each
//! holds and copies one version of a key, and costs about what a read of the
//! span without the rewritten key does.

use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::with_trace;
use engram_store::record::{PropertyId, Record};
use engram_store::{ColumnScanEnd, Store, StoredValue};
use std::time::Instant;

/// A temp directory that cleans up after itself.
struct TmpDir(std::path::PathBuf);
impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-span-one-version-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn prefix() -> KeyPrefix {
    KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) }
}

fn body(i: u32) -> Vec<u8> {
    i.to_be_bytes().to_vec()
}

fn int64(v: i64) -> Vec<u8> {
    let mut out = vec![Tag::INT64.byte()];
    out.extend_from_slice(&v.to_le_bytes());
    out
}

fn string(s: &str) -> Vec<u8> {
    let mut out = vec![Tag::STRING.byte()];
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    out
}

/// The property the column scans read.
const COLUMN: u32 = 1;

/// Keys of one version each.
const COLD: u32 = 50;

/// The rewritten key: its body sorts after every other key's.
const HOT: u32 = 1_000_000;

/// The rewritten key's versions.
const HOT_VERSIONS: i64 = 20_000;

/// A record's padding, of a property no read here asks for: each version of
/// the rewritten key is a kilobyte, so a copy of its history is twenty
/// megabytes.
const PAD: usize = 1_000;

/// Reads a sample of the timings runs, and samples taken.
const READS: usize = 5;
const SAMPLES: usize = 9;

/// A read's answer: each key's body and the value it read.
type Rows = Vec<(Vec<u8>, Vec<u8>)>;

fn record(v: i64) -> Vec<u8> {
    let mut r = Record::new();
    r.set(PropertyId(COLUMN), int64(v));
    r.set(PropertyId(2), string(&"p".repeat(PAD)));
    r.encode()
}

/// [`COLD`] keys of one version in one paged segment, and the [`HOT`] key's
/// [`HOT_VERSIONS`] versions sealed and spilled into a second: two sources,
/// so every span read takes the windowed merge, with no tail.
fn store_with_a_rewritten_key(dir: &TmpDir) -> (Store, std::sync::Arc<engram_store::paged::BlockCache>) {
    let store = Store::new();
    for i in 0..COLD {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(i64::from(i)))).expect("a key of one version");
    }
    let cache = store.into_paged(dir.path(), 1 << 30).expect("into_paged");
    for s in 0..HOT_VERSIONS {
        store.put(&prefix(), &body(HOT), StoredValue::Plain(record(s))).expect("a version of the rewritten key");
    }
    store.seal().expect("seal");
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    assert_eq!(store.segment_count(), 2, "the premise: two sealed segments");
    assert_eq!(store.resident_segment_count(), 0, "the premise: both paged");
    assert_eq!(store.tail_versions(), 0, "the premise: no tail");
    (store, cache)
}

/// The median of `samples` timings of `reads` runs of `f`, in microseconds.
fn median_us(mut f: impl FnMut()) -> u128 {
    let mut us: Vec<u128> = (0..SAMPLES)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..READS {
                f();
            }
            t.elapsed().as_micros()
        })
        .collect();
    us.sort_unstable();
    us[us.len() / 2]
}

fn counter(trace: &engram_observe::Trace, name: &str) -> u64 {
    trace.counters().get(name).copied().unwrap_or(0)
}

/// A COLUMN SCAN OVER A KEY OF TWENTY THOUSAND VERSIONS COPIES ONE OF THEM.
/// What the scan tells its look it holds is a version of each key, not the
/// rewritten key's history; the versions it copies are one a key; and a scan
/// of the span holding the rewritten key costs about what one of the span
/// without it does.
#[test]
fn a_column_scan_over_a_key_of_twenty_thousand_versions_copies_one_of_them() {
    let dir = TmpDir::new("column");
    let (store, _cache) = store_with_a_rewritten_key(&dir);
    let ts = store.now_ts();
    let scan = |hi: Option<&[u8]>| -> (Rows, u64) {
        let mut out: Rows = Vec::new();
        let mut told = 0u64;
        let end = store.scan_column_range_with_until(
            &prefix(),
            &[],
            hi,
            COLUMN,
            ts,
            usize::MAX,
            &mut |held| {
                told = told.max(held);
                true
            },
            &mut |k, v| out.push((k.to_vec(), v.to_vec())),
        );
        assert!(matches!(end, ColumnScanEnd::Done(_)), "an unbudgeted scan nothing stops ends done");
        (out, told)
    };
    let (got, told) = scan(None);
    let mut want: Vec<(Vec<u8>, Vec<u8>)> = (0..COLD).map(|i| (body(i), int64(i64::from(i)))).collect();
    want.push((body(HOT), int64(HOT_VERSIONS - 1)));
    assert_eq!(got, want, "each key's newest value of the column");
    // A logical key is the 13-byte prefix and the 4-byte body.
    let one_each = u64::from(COLD + 1) * (13 + 4 + record(0).len()) as u64;
    assert!(
        told <= 2 * one_each,
        "the scan told its look it held {told} bytes, where one version of each of its {} keys is {one_each}: it \
         copied the rewritten key's {HOT_VERSIONS} versions",
        COLD + 1
    );
    let ((), trace) = with_trace(|| {
        scan(None);
    });
    let copied = counter(&trace, "store.span versions copied");
    assert!(
        copied > 0 && copied <= u64::from(COLD + 1),
        "a scan of {} keys, each in one source, copied {copied} versions: more than one a key",
        COLD + 1
    );
    let without = median_us(|| {
        scan(Some(&body(COLD)));
    });
    let with = median_us(|| {
        scan(None);
    });
    assert!(
        with <= 4 * without + 1_000,
        "{READS} scans of the span holding the rewritten key took {with} us, against {without} us for the span \
         without it"
    );
}

/// A SPAN WALK OVER A KEY OF TWENTY THOUSAND VERSIONS COPIES ONE OF THEM, by
/// value and by key alone: each answers every key once, the rewritten key at
/// its newest value; a walk of the span holding it costs about what one of
/// the span without it does; and the versions it copies are one a key.
#[test]
fn a_span_walk_over_a_key_of_twenty_thousand_versions_copies_one_of_them() {
    let dir = TmpDir::new("walk");
    let (store, _cache) = store_with_a_rewritten_key(&dir);
    let ts = store.now_ts();
    let walk = |to: Option<&[u8]>| -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        store.for_each_range(&prefix(), &[], &[], to, ts, &mut |k, v| {
            out.push((k.to_vec(), v.to_vec()));
            true
        });
        out
    };
    let keys = |to: Option<&[u8]>| -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = Vec::new();
        store.for_each_key_range(&prefix(), &[], &[], to, ts, &mut |k| {
            out.push(k.to_vec());
            true
        });
        out
    };
    let mut want: Vec<(Vec<u8>, Vec<u8>)> = (0..COLD).map(|i| (body(i), record(i64::from(i)))).collect();
    want.push((body(HOT), record(HOT_VERSIONS - 1)));
    assert_eq!(walk(None), want, "each key's newest record");
    assert_eq!(keys(None), want.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(), "each key once");
    let without = median_us(|| {
        walk(Some(&body(COLD)));
    });
    let with = median_us(|| {
        walk(None);
    });
    assert!(
        with <= 4 * without + 1_000,
        "{READS} walks by value of the span holding the rewritten key took {with} us, against {without} us for \
         the span without it"
    );
    let without = median_us(|| {
        keys(Some(&body(COLD)));
    });
    let with = median_us(|| {
        keys(None);
    });
    assert!(
        with <= 4 * without + 1_000,
        "{READS} walks by key of the span holding the rewritten key took {with} us, against {without} us for the \
         span without it"
    );
    let one_a_key = |form: &str, trace: &engram_observe::Trace| {
        let copied = counter(trace, "store.span versions copied");
        assert!(
            copied > 0 && copied <= u64::from(COLD + 1),
            "a walk {form} of {} keys, each in one source, copied {copied} versions: more than one a key",
            COLD + 1
        );
    };
    let ((), trace) = with_trace(|| {
        walk(None);
    });
    one_a_key("by value", &trace);
    let ((), trace) = with_trace(|| {
        keys(None);
    });
    one_a_key("by key", &trace);
}
