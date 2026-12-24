#![allow(clippy::disallowed_methods)]
//! A read of a key sealed into a paged segment steps over its newest version
//! alone, however many versions the key holds (ledger L-2460).
//!
//! A paged segment's block holds each key's versions oldest first, read in
//! place, and its index records where each key's newest version starts: a
//! read whose point is at or above that version takes it directly, stepping
//! over no other, and `store.flat versions stepped` counts what a read steps
//! over. A read at a point below the newest walks the versions, and answers
//! the version its point sees. Here a key sealed with sixty thousand
//! versions is read at the clock, by key and across a span, and at points
//! below its newest.

use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::with_trace;
use engram_store::record::{PropertyId, Record};
use engram_store::{Store, StoredValue};
use std::time::Instant;

/// A temp directory that cleans up after itself.
struct TmpDir(std::path::PathBuf);
impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-sealed-newest-{tag}-{}-{}",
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

/// The property the column scans read.
const COLUMN: u32 = 1;

/// Keys of one version each.
const COLD: u32 = 20;

/// The rewritten key: its body sorts after every other key's.
const HOT: u32 = 1_000_000;

/// The rewritten key's versions.
const HOT_VERSIONS: i64 = 60_000;

/// Reads a sample of the timings runs, and samples taken.
const READS: usize = 20;
const SAMPLES: usize = 9;

fn record(v: i64) -> Vec<u8> {
    let mut r = Record::new();
    r.set(PropertyId(COLUMN), int64(v));
    r.encode()
}

/// The [`COLD`] keys, then the [`HOT`] key's [`HOT_VERSIONS`] versions, each
/// version's commit stamp kept. With `apart`, the cold keys are made paged
/// first and the rewritten key's versions are sealed and spilled into a
/// segment of their own; otherwise every version is paged into one segment.
fn store_with_a_rewritten_key(
    dir: &TmpDir,
    apart: bool,
) -> (Store, std::sync::Arc<engram_store::paged::BlockCache>, Vec<u64>) {
    let store = Store::new();
    for i in 0..COLD {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(i64::from(i)))).expect("a key of one version");
    }
    let early = apart.then(|| store.into_paged(dir.path(), 256 << 20).expect("into_paged"));
    let stamps: Vec<u64> = (0..HOT_VERSIONS)
        .map(|s| store.put(&prefix(), &body(HOT), StoredValue::Plain(record(s))).expect("a version"))
        .collect();
    let cache = match early {
        Some(cache) => {
            store.seal().expect("seal");
            store.spill_sealed_into(dir.path(), &cache).expect("spill");
            cache
        }
        None => store.into_paged(dir.path(), 256 << 20).expect("into_paged"),
    };
    assert_eq!(store.segment_count(), if apart { 2 } else { 1 }, "the premise: the segments");
    assert_eq!(store.resident_segment_count(), 0, "the premise: every segment paged");
    assert_eq!(store.tail_versions(), 0, "the premise: no tail");
    (store, cache, stamps)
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

fn stepped(trace: &engram_observe::Trace) -> u64 {
    trace.counters().get("store.flat versions stepped").copied().unwrap_or(0)
}

/// A POINT READ OF A KEY SEALED WITH SIXTY THOUSAND VERSIONS STEPS OVER ONE.
/// It answers the newest version and costs about what a read of a key of one
/// version does; a read at a point below the newest answers the version that
/// point sees.
#[test]
fn a_point_read_of_a_key_sealed_with_sixty_thousand_versions_steps_over_one() {
    let dir = TmpDir::new("point");
    let (store, _cache, stamps) = store_with_a_rewritten_key(&dir, true);
    assert_eq!(store.get(&prefix(), &body(HOT)), Some(record(HOT_VERSIONS - 1)), "the newest version");
    assert_eq!(store.get(&prefix(), &body(3)), Some(record(3)), "a key of one version");
    for at in [0usize, 1, 29_999, 59_998] {
        assert_eq!(
            store.get_at(&prefix(), &body(HOT), stamps[at]),
            Some(record(at as i64)),
            "a read at the stamp of version {at} answers it"
        );
        assert_eq!(
            store.get_at(&prefix(), &body(HOT), stamps[at + 1] - 1),
            Some(record(at as i64)),
            "a read just below version {} answers version {at}",
            at + 1
        );
    }
    assert_eq!(store.get_at(&prefix(), &body(HOT), stamps[0] - 1), None, "before its first version, no key");
    let one = median_us(|| {
        store.get(&prefix(), &body(3));
    });
    let many = median_us(|| {
        store.get(&prefix(), &body(HOT));
    });
    assert!(
        many <= 4 * one + 1_000,
        "{READS} reads of the key sealed with {HOT_VERSIONS} versions took {many} us, against {one} us for a key \
         of one version"
    );
    let (got, trace) = with_trace(|| store.get(&prefix(), &body(HOT)));
    assert_eq!(got, Some(record(HOT_VERSIONS - 1)));
    let n = stepped(&trace);
    assert!(
        (1..=2).contains(&n),
        "a point read of the key sealed with {HOT_VERSIONS} versions stepped over {n} of them"
    );
    let (got, trace) = with_trace(|| store.get_at(&prefix(), &body(HOT), stamps[100]));
    assert_eq!(got, Some(record(100)));
    assert!(stepped(&trace) >= 1, "a read below the newest walks the versions, and counts them");
}

/// A SPAN READ THROUGH A KEY SEALED WITH SIXTY THOUSAND VERSIONS STEPS OVER
/// ONE OF THEM: the walk of a single paged segment with no tail, which reads
/// the segment in place, and the windowed merge of two, by value, by key and
/// as a column. Each answers every key once, the rewritten key at its newest
/// value.
#[test]
fn a_span_read_through_a_key_sealed_with_sixty_thousand_versions_steps_over_one() {
    for apart in [false, true] {
        let dir = TmpDir::new("span");
        let (store, _cache, _) = store_with_a_rewritten_key(&dir, apart);
        let ts = store.now_ts();
        let mut want: Vec<(Vec<u8>, Vec<u8>)> = (0..COLD).map(|i| (body(i), record(i64::from(i)))).collect();
        want.push((body(HOT), record(HOT_VERSIONS - 1)));
        let keys = u64::from(COLD + 1);
        let (got, trace) = with_trace(|| {
            let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            store.for_each_span(&prefix(), &[], ts, &mut |k, v| {
                out.push((k.to_vec(), v.to_vec()));
                true
            });
            out
        });
        assert_eq!(got, want, "each key's newest record (segments apart: {apart})");
        let n = stepped(&trace);
        assert!(n <= 2 * keys, "a walk by value of {keys} keys (segments apart: {apart}) stepped over {n} versions");
        let (got, trace) = with_trace(|| {
            let mut out: Vec<Vec<u8>> = Vec::new();
            store.for_each_key_span(&prefix(), &[], ts, &mut |k| {
                out.push(k.to_vec());
                true
            });
            out
        });
        assert_eq!(got, want.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(), "each key once");
        let n = stepped(&trace);
        assert!(n <= 2 * keys, "a walk by key of {keys} keys (segments apart: {apart}) stepped over {n} versions");
        let (got, trace) = with_trace(|| store.scan_column_at(&prefix(), &[], COLUMN, ts));
        let mut column: Vec<(Vec<u8>, Vec<u8>)> = (0..COLD).map(|i| (body(i), int64(i64::from(i)))).collect();
        column.push((body(HOT), int64(HOT_VERSIONS - 1)));
        assert_eq!(got, column, "each key's newest value of the column");
        let n = stepped(&trace);
        assert!(n <= 2 * keys, "a column scan of {keys} keys (segments apart: {apart}) stepped over {n} versions");
        // What a read of the span holding the rewritten key costs, against
        // one of the span without it.
        let walk = |to: Option<&[u8]>| {
            store.for_each_key_range(&prefix(), &[], &[], to, ts, &mut |_| true);
        };
        let without = median_us(|| walk(Some(&body(COLD))));
        let with = median_us(|| walk(None));
        assert!(
            with <= 4 * without + 1_000,
            "{READS} walks by key of the span holding the key sealed with {HOT_VERSIONS} versions (segments apart: \
             {apart}) took {with} us, against {without} us for the span without it"
        );
        let scan = |hi: Option<&[u8]>| {
            store.scan_column_range_with(&prefix(), &[], hi, COLUMN, ts, usize::MAX, &mut |_, _| {});
        };
        let without = median_us(|| scan(Some(&body(COLD))));
        let with = median_us(|| scan(None));
        assert!(
            with <= 4 * without + 1_000,
            "{READS} column scans of the span holding the key sealed with {HOT_VERSIONS} versions (segments apart: \
             {apart}) took {with} us, against {without} us for the span without it"
        );
        // The count is the one each read above was held to.
        let ((), trace) = with_trace(|| walk(None));
        let n = stepped(&trace);
        assert!(
            (1..=2 * keys).contains(&n),
            "a walk by key of {keys} keys (segments apart: {apart}) stepped over {n} versions"
        );
    }
}
