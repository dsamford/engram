//! A column scan over a store that pages holds a window of a paged segment's
//! rows at a time and the write tail's rows, never the partition, answers
//! exactly as it did, and ends within a window once its caller says stop
//! (ledger L-2099).
//!
//! A paged segment carries no column blocks, so every column scan of a
//! paged store resolved each visible row of its span, key and decrypted
//! record owned, into one map before the column was read from it. A scan
//! with no budget — a vector index's build, a property's statistics — held
//! the whole partition that way, out of reach of any stop: on a loaded server
//! (build 1030) two or three of them overlapping held 10 to 15 GB with
//! their statements' meters at 0 MB, and the kernel killed the server in its
//! third wave. Now a paged segment's rows are read a window of its blocks at
//! a time, each row's one column decoded as it passes; only the tail's rows,
//! which shadow the segments', are resolved into a map first.

use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::record::{PropertyId, Record};
use engram_store::{
    ColumnScanEnd, SPAN_WINDOW_BLOCKS, Store, StoredValue, VectorIndex, encode_f32_vector, take_column_scan_rows_peak,
};
use engram_observe::with_trace;
use std::sync::Mutex;

/// The tests of this file set process-wide figures (the byte budget is the
/// store's own, but the peaks are read per thread): one at a time, so a
/// test's failure line names its own scan.
static ONE: Mutex<()> = Mutex::new(());

/// A temp directory that cleans up after itself.
struct TmpDir(std::path::PathBuf);
impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-column-window-{tag}-{}-{}",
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

/// The property under scan.
const COLUMN: u32 = 1;

/// A record's large body, of a property no scan here reads: A loaded server's node
/// records are about 1.75 KB.
const BODY_BYTES: usize = 2_000;

/// Rows in the partition: a record of [`BODY_BYTES`] and more, so a few to a
/// 16 KiB block and some thousands of blocks.
const N: u32 = 10_000;

/// Row `i`'s record: the column `v` (none for `None`) and a large body.
fn record(v: Option<i64>, i: u32) -> Vec<u8> {
    let mut r = Record::new();
    if let Some(v) = v {
        r.set(PropertyId(COLUMN), int64(v));
    }
    r.set(PropertyId(2), string(&format!("{i:08}{}", "b".repeat(BODY_BYTES))));
    r.encode()
}

/// [`N`] rows, every seventh lacking the column, in one paged segment.
fn paged(dir: &TmpDir) -> (Store, std::sync::Arc<engram_store::paged::BlockCache>) {
    let store = Store::new();
    for i in 0..N {
        let v = (i % 7 != 3).then_some(i64::from(i));
        store.put(&prefix(), &body(i), StoredValue::Plain(record(v, i))).expect("seed");
    }
    let cache = store.into_paged(dir.path(), 1 << 20).expect("into_paged");
    (store, cache)
}

/// Writes into the tail over the span: values changed, rows deleted, the
/// column taken off a row and put on one that lacked it, rows added past
/// the end; `round` changes what each writes.
fn churn(store: &Store, round: i64) {
    for i in (0..N).step_by(101) {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(Some(-(i64::from(i)) - round), i))).expect("change");
    }
    for i in (5..N).step_by(211) {
        store.delete(&prefix(), &body(i));
    }
    store.put(&prefix(), &body(17), StoredValue::Plain(record(None, 17))).expect("column taken off");
    store.put(&prefix(), &body(3), StoredValue::Plain(record(Some(round * 1_000), 3))).expect("column put on");
    for i in 0..40 {
        let k = N + u32::try_from(round).expect("a small round") * 100 + i;
        store.put(&prefix(), &body(k), StoredValue::Plain(record(Some(i64::from(k)), k))).expect("added");
    }
}

/// The column as a scan of every record answers it, at `ts`: each live row's
/// value of the column, by body.
fn reference(store: &Store, ts: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
    store
        .scan_at(&prefix(), ts)
        .into_iter()
        .filter_map(|(b, bytes)| {
            let rec = Record::decode(&bytes).expect("a record");
            rec.get(PropertyId(COLUMN)).map(|v| (b, v.to_vec()))
        })
        .collect()
}

/// A COLUMN SCAN BESIDE THE TAIL'S VERSIONS HOLDS A WINDOW AND THE TAIL. One
/// paged segment of large records and versions in the tail — a server once
/// it takes writes: the scan with no budget answers every live row's value,
/// as a scan of the records does, and what it held at its peak is the tail's
/// rows and a window of the segment's, not the partition's.
#[test]
fn a_column_scan_beside_the_tails_versions_holds_a_window_not_the_partition() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("tail");
    let (store, _cache) = paged(&dir);
    churn(&store, 1);
    let tail = store.tail_versions() as u64;
    assert!(tail > 0, "the premise: the tail holds versions");
    store.set_span_window_blocks(4);
    let _ = take_column_scan_rows_peak();
    let got = store.scan_column_at(&prefix(), &[], COLUMN, u64::MAX);
    let peak = take_column_scan_rows_peak();
    assert_eq!(got, reference(&store, u64::MAX), "the column as the records say it");
    assert!(
        peak <= tail + u64::from(N / 20),
        "a column scan of {N} rows of {BODY_BYTES} bytes and more beside {tail} tail version(s) held {peak} rows at \
         once: it resolved the partition into a map, not a window of four blocks"
    );
    // At the width a server walks with: 64 blocks a window.
    store.set_span_window_blocks(SPAN_WINDOW_BLOCKS);
    let _ = take_column_scan_rows_peak();
    let got = store.scan_column_at(&prefix(), &[], COLUMN, u64::MAX);
    let peak = take_column_scan_rows_peak();
    assert_eq!(got, reference(&store, u64::MAX));
    assert!(peak <= tail + u64::from(N / 8), "a column scan at the default width held {peak} of {N} rows at once");
}

/// A COLUMN SCAN OVER TWO PAGED SEGMENTS HOLDS A WINDOW, each segment
/// contributing a window's blocks, the newer segment's rows shadowing the
/// older's.
#[test]
fn a_column_scan_over_two_paged_segments_holds_a_window_not_the_partition() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("two");
    let (store, cache) = paged(&dir);
    churn(&store, 1);
    store.seal().expect("seal");
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    assert_eq!(store.segment_count(), 2, "the premise: two sealed segments");
    assert_eq!(store.resident_segment_count(), 0, "the premise: both paged");
    assert_eq!(store.tail_versions(), 0, "the premise: no tail");
    store.set_span_window_blocks(4);
    let _ = take_column_scan_rows_peak();
    let got = store.scan_column_at(&prefix(), &[], COLUMN, u64::MAX);
    let peak = take_column_scan_rows_peak();
    assert_eq!(got, reference(&store, u64::MAX), "the newer segment's rows shadow the older's");
    assert!(peak <= u64::from(N / 10), "a column scan over two paged segments of {N} rows held {peak} rows at once");
}

/// A COLUMN SCAN ANSWERS AS A SCAN OF THE RECORDS DOES, at every window
/// width from one block to the whole span: over the tail's changes,
/// deletes and additions; over two paged segments with the tail's versions
/// above both; at a point in time below the newest commits, where the
/// versions above it are not seen; and in each part of the span a ranged
/// read asks for, budgeted and not, by value and by presence.
#[test]
fn a_column_scan_answers_as_a_scan_does_across_tail_versions_deletes_two_segments_and_window_edges() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("diff");
    let (store, cache) = paged(&dir);
    churn(&store, 1);
    let before_second = store.now_ts();
    store.seal().expect("seal");
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    churn(&store, 2);
    let before_third = store.now_ts();
    churn(&store, 3);
    assert_eq!(store.segment_count(), 2, "the premise: two segments");
    assert!(store.tail_versions() > 0, "the premise: versions in the tail above both");
    for blocks in [1usize, 2, 3, 7, SPAN_WINDOW_BLOCKS, 1 << 20] {
        store.set_span_window_blocks(blocks);
        for ts in [u64::MAX, before_third, before_second] {
            let want = reference(&store, ts);
            assert_eq!(
                store.scan_column_at(&prefix(), &[], COLUMN, ts),
                want,
                "the whole column at {ts}, {blocks} block(s) a window"
            );
            let mut each = Vec::new();
            assert!(store.scan_column_each(&prefix(), &[], COLUMN, ts, &mut |_| true, &mut |b, v| {
                each.push((b.to_vec(), v.to_vec()));
            }));
            assert_eq!(each, want, "the column handed over once a key, in key order, at {ts}, {blocks} block(s)");
            // A part of the span, ranged as a label's read is.
            let (lo, hi) = (body(1_234), body(7_777));
            let part: Vec<(Vec<u8>, Vec<u8>)> =
                want.iter().filter(|(b, _)| *b >= lo && *b < hi).cloned().collect();
            assert_eq!(
                store.scan_column_range_at(&prefix(), &lo, Some(&hi), COLUMN, ts, usize::MAX),
                Some(part.clone()),
                "a part of the column at {ts}, {blocks} block(s)"
            );
            let mut visited = Vec::new();
            let n = store.scan_column_range_with(&prefix(), &lo, Some(&hi), COLUMN, ts, usize::MAX, &mut |b, v| {
                visited.push((b.to_vec(), v.to_vec()));
            });
            visited.sort();
            visited.dedup_by(|a, b| a.0 == b.0);
            assert_eq!(visited, part, "the part visited at {ts}, {blocks} block(s)");
            assert_eq!(n, Some(part.len() as u64), "one visit a key where no key is blocked twice");
            let presence: Vec<Vec<u8>> = part.iter().map(|(b, _)| b.clone()).collect();
            assert_eq!(
                store.scan_column_presence_at(&prefix(), &lo, Some(&hi), COLUMN, ts, usize::MAX),
                Some(presence),
                "the part's presence at {ts}, {blocks} block(s)"
            );
        }
    }
}

/// A COLUMN SCAN BESIDE A COMPACTED SEGMENT'S BLOCKS ANSWERS AS A SCAN DOES.
/// A store that pages compacts its young segments into one in memory whose
/// common rows are column blocks, beside its paged base, until its next
/// spill: rows written since the base, some of them over the base's keys,
/// are read from those blocks, newer than the base's rows of the same keys,
/// and tail versions over both.
#[test]
fn a_column_scan_beside_a_compacted_segments_blocks_answers_as_a_scan_does() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("blocks");
    let (store, _cache) = paged(&dir);
    // Two young segments over the base: a run of the base's keys changed,
    // and rows past its end, all of one shape.
    for i in 2_000..2_300u32 {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(Some(-i64::from(i)), i))).expect("change");
    }
    store.seal().expect("seal");
    for i in N..N + 300 {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(Some(i64::from(i)), i))).expect("add");
    }
    store.seal().expect("seal");
    store.compact();
    assert!(store.columnar_stats().0 > 0, "the premise: the compacted segment holds column blocks");
    assert_eq!(store.segment_count(), 2, "the premise: the paged base and the compacted segment");
    assert_eq!(store.resident_segment_count(), 1, "the premise: the compacted segment is in memory");
    churn(&store, 4);
    for blocks in [1usize, 4, SPAN_WINDOW_BLOCKS] {
        store.set_span_window_blocks(blocks);
        let want = reference(&store, u64::MAX);
        assert_eq!(store.scan_column_at(&prefix(), &[], COLUMN, u64::MAX), want, "{blocks} block(s) a window");
        let mut each = Vec::new();
        assert!(store.scan_column_each(&prefix(), &[], COLUMN, u64::MAX, &mut |_| true, &mut |b, v| {
            each.push((b.to_vec(), v.to_vec()));
        }));
        assert_eq!(each, want, "handed over once a key, {blocks} block(s) a window");
        let presence: Vec<Vec<u8>> = want.iter().map(|(b, _)| b.clone()).collect();
        assert_eq!(
            store.scan_column_presence_at(&prefix(), &[], None, COLUMN, u64::MAX, usize::MAX),
            Some(presence),
            "presence, {blocks} block(s) a window"
        );
    }
}

/// THE BUDGETS KEEP THEIR MEANING. A budgeted read of a part of the span
/// declines where the rows it would visit, or the record bytes it would
/// resolve, pass its budget — by value and by presence — and answers in
/// full where they do not, whatever the window.
#[test]
fn a_budgeted_column_scan_declines_where_it_did_and_answers_in_full_where_it_did() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("budget");
    let (store, _cache) = paged(&dir);
    churn(&store, 1);
    let (lo, hi) = (body(2_000), body(3_000));
    let want: Vec<(Vec<u8>, Vec<u8>)> =
        reference(&store, u64::MAX).into_iter().filter(|(b, _)| *b >= lo && *b < hi).collect();
    for blocks in [1usize, 4, SPAN_WINDOW_BLOCKS] {
        store.set_span_window_blocks(blocks);
        // About a thousand rows in the part: a budget of 500 visits declines.
        assert_eq!(store.scan_column_range_at(&prefix(), &lo, Some(&hi), COLUMN, u64::MAX, 500), None);
        assert_eq!(store.scan_column_presence_at(&prefix(), &lo, Some(&hi), COLUMN, u64::MAX, 500), None);
        assert_eq!(
            store.scan_column_range_at(&prefix(), &lo, Some(&hi), COLUMN, u64::MAX, 4_000),
            Some(want.clone()),
            "within its budget, the part in full"
        );
        // A byte budget of a megabyte declines a part of two megabytes of
        // records, budgeted however many rows it allows.
        store.set_column_scan_byte_budget(1 << 20);
        assert_eq!(store.scan_column_range_at(&prefix(), &lo, Some(&hi), COLUMN, u64::MAX, 4_000), None);
        assert_eq!(store.scan_column_presence_at(&prefix(), &lo, Some(&hi), COLUMN, u64::MAX, 4_000), None);
        // A read with no budget is never declined by its bytes.
        assert_eq!(
            store.scan_column_range_at(&prefix(), &lo, Some(&hi), COLUMN, u64::MAX, usize::MAX),
            Some(want.clone())
        );
        store.set_column_scan_byte_budget(256 << 20);
    }
}

/// A STOPPED COLUMN SCAN ENDS WITHIN A WINDOW. A scan whose caller's look
/// says go on once and stop after is handed no more than a window's rows
/// before it ends, and says it was stopped; the look is asked as the scan
/// walks, told what the scan holds. A ranged read its look stops says so
/// too, and is not taken for a decline.
#[test]
fn a_stopped_column_scan_ends_within_a_window() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("stop");
    let (store, _cache) = paged(&dir);
    churn(&store, 1);
    store.set_span_window_blocks(4);
    let mut looks = 0u32;
    let mut handed = 0u64;
    let _ = take_column_scan_rows_peak();
    let complete = store.scan_column_each(
        &prefix(),
        &[],
        COLUMN,
        u64::MAX,
        &mut |_held| {
            looks += 1;
            looks < 2
        },
        &mut |_, _| handed += 1,
    );
    let peak = take_column_scan_rows_peak();
    assert!(looks >= 2, "the scan looked at its caller as it walked: {looks} look(s)");
    assert!(!complete, "a scan its look stopped says so");
    assert!(
        handed <= u64::from(N / 20),
        "a scan of {N} rows its look stopped after its first window was handed {handed} rows: the stop did not \
         reach it"
    );
    assert!(peak <= store.tail_versions() as u64 + u64::from(N / 20), "a stopped scan held {peak} rows");
    let mut asked = 0u32;
    let end = store.scan_column_range_with_until(
        &prefix(),
        &body(0),
        None,
        COLUMN,
        u64::MAX,
        usize::MAX,
        &mut |_| {
            asked += 1;
            false
        },
        &mut |_, _| {},
    );
    assert_eq!(end, ColumnScanEnd::Stopped, "a ranged read its look stopped is stopped, not declined");
    assert!(asked >= 1);
}

/// [`N`] rows of a store none of whose segments pages — a `--data-dir`
/// server's, an embedded database's — every seventh lacking the column, in
/// one segment in memory, compacted into column blocks when `compacted`
/// says so, and versions in its tail.
fn resident(compacted: bool) -> Store {
    let store = Store::new();
    for i in 0..N {
        let v = (i % 7 != 3).then_some(i64::from(i));
        store.put(&prefix(), &body(i), StoredValue::Plain(record(v, i))).expect("seed");
    }
    store.seal().expect("seal");
    if compacted {
        store.compact_all();
        assert!(store.columnar_stats().1 >= N as usize / 2, "the premise: the rows are column blocks");
    }
    churn(&store, 1);
    assert!(store.tail_versions() > 0, "the premise: the tail holds versions");
    assert_eq!(store.resident_segment_count(), store.segment_count(), "the premise: no segment pages");
    store
}

/// A COLUMN READ OVER A STORE THAT PAGES NO SEGMENT READS ITS STOP EVERY
/// 1,024 ROWS (ledger L-2099's review). Its look was asked only while the
/// read resolved its rows in row form: over a segment compacted into column
/// blocks, a read of every node — a vector index's build, a property's
/// statistics, a label's aggregate, a read of presence — walked its block
/// rows, and handed its entries over, asking nothing, so a stopped
/// statement's read ran to its end. Each read here, ordered or not, by value
/// and by presence, over block rows and over rows in row form, asks its look
/// every 1,024 rows, ends at the look that says stop, and answers as a scan
/// of the records does when nothing stops it.
#[test]
fn a_column_read_over_a_store_that_pages_no_segment_reads_its_stop_every_1024_rows() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for compacted in [true, false] {
        let store = resident(compacted);
        let want = reference(&store, u64::MAX);
        let mut looks = 0u64;
        let mut each = Vec::new();
        assert!(store.scan_column_each(
            &prefix(),
            &[],
            COLUMN,
            u64::MAX,
            &mut |_| {
                looks += 1;
                true
            },
            &mut |b, v| each.push((b.to_vec(), v.to_vec())),
        ));
        assert_eq!(each, want, "the column handed over once a key, in key order (compacted: {compacted})");
        assert!(
            looks >= want.len() as u64 / 1024,
            "a read of {} rows asked its look {looks} time(s) (compacted: {compacted})",
            want.len()
        );
        // Stopped at its third look: no more than two looks' rows handed.
        let (mut asked, mut handed) = (0u32, 0u64);
        let complete = store.scan_column_each(
            &prefix(),
            &[],
            COLUMN,
            u64::MAX,
            &mut |_| {
                asked += 1;
                asked < 3
            },
            &mut |_, _| handed += 1,
        );
        assert!(!complete, "an ordered read its look stopped ran to its end (compacted: {compacted})");
        assert!(handed <= 3 * 1024, "an ordered read its look stopped handed over {handed} rows (compacted: {compacted})");
        let (mut asked, mut handed) = (0u32, 0u64);
        let end = store.scan_column_range_with_until(
            &prefix(),
            &body(0),
            None,
            COLUMN,
            u64::MAX,
            usize::MAX,
            &mut |_| {
                asked += 1;
                asked < 3
            },
            &mut |_, _| handed += 1,
        );
        assert_eq!(end, ColumnScanEnd::Stopped, "a label's read its look stopped ran to its end (compacted: {compacted})");
        assert!(handed <= 3 * 1024, "a label's read its look stopped handed over {handed} rows (compacted: {compacted})");
        let mut asked = 0u32;
        let end = store.scan_column_presence_until(&prefix(), &body(0), None, COLUMN, u64::MAX, usize::MAX, &mut |_| {
            asked += 1;
            asked < 3
        });
        assert_eq!(end, ColumnScanEnd::Stopped, "a read of presence its look stopped ran to its end (compacted: {compacted})");
    }
}

/// AN ORDERED COLUMN READ OVER A STORE THAT PAGES NO SEGMENT HOLDS ITS TAIL,
/// NOT THE PARTITION (ledger L-2099's review). A read that hands each key
/// over once and in key order — a vector index's build, a property's
/// statistics — collected every row-form record of its span into a map, and
/// every entry of the column besides, and handed them over once its walk had
/// ended: over a store that pages no segment it held the partition. It
/// streams as over a store that pages: the tail's rows read first, the
/// segment's rows read where they lie, each entry handed over as it is
/// merged.
#[test]
fn an_ordered_column_read_over_a_store_that_pages_no_segment_holds_its_tail_not_the_partition() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for compacted in [false, true] {
        let store = resident(compacted);
        let tail = store.tail_versions() as u64;
        let _ = take_column_scan_rows_peak();
        let mut each = Vec::new();
        assert!(store.scan_column_each(&prefix(), &[], COLUMN, u64::MAX, &mut |_| true, &mut |b, v| {
            each.push((b.to_vec(), v.to_vec()));
        }));
        let peak = take_column_scan_rows_peak();
        assert_eq!(each, reference(&store, u64::MAX), "compacted: {compacted}");
        assert!(
            peak <= tail,
            "an ordered read of {N} rows beside {tail} tail version(s) held {peak} rows at once: it collected the \
             partition's records (compacted: {compacted})"
        );
    }
}

/// A row of another tenant's: the column alone, a few bytes.
fn small(i: u32) -> Vec<u8> {
    let mut r = Record::new();
    r.set(PropertyId(COLUMN), int64(i64::from(i)));
    r.encode()
}

/// A COLUMN READ BESIDE TEN THOUSAND TENANTS' COMPACTED BLOCKS READS ITS OWN
/// BLOCKS ALONE (ledger L-2099's review; owner item 48). A store that pages
/// compacts its young segments into one in memory, beside its paged base,
/// whose column blocks are one a tenant's partition and signature across the
/// whole store. A read of one tenant's column took a cursor over every block
/// of that segment in each of its windows, empty or not, and peeked at each
/// for every key: O(the store's blocks) a key, for every tenant's columnar
/// aggregate, statistics and vector build. It takes a cursor over a block
/// only in a window where the block has rows: here a few for its own
/// tenant's block, and none for the ten thousand others'.
#[test]
fn a_column_read_beside_ten_thousand_tenants_compacted_blocks_reads_its_own_blocks_alone() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("tenants");
    let (store, _cache) = paged(&dir);
    // Two young segments: this tenant's run of the base's keys changed, and
    // sixty-four rows — a block's least — of each of ten thousand others.
    for i in 2_000..2_300u32 {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(Some(-i64::from(i)), i))).expect("change");
    }
    for half in [2..5_002u32, 5_002..10_002u32] {
        for realm in half {
            let other = KeyPrefix { realm: Realm(realm), ..prefix() };
            for i in 0..64u32 {
                store.put(&other, &body(i), StoredValue::Plain(small(i))).expect("another tenant's row");
            }
        }
        store.seal().expect("seal");
    }
    store.compact();
    let (blocks, _) = store.columnar_stats();
    assert!(blocks >= 10_000, "the premise: the compacted segment holds every tenant's blocks, {blocks}");
    assert_eq!(store.resident_segment_count(), 1, "the premise: one compacted segment beside the paged base");
    store.set_span_window_blocks(4);
    let want = reference(&store, u64::MAX);
    let (got, trace) = with_trace(|| {
        let mut each = Vec::new();
        assert!(store.scan_column_each(&prefix(), &[], COLUMN, u64::MAX, &mut |_| true, &mut |b, v| {
            each.push((b.to_vec(), v.to_vec()));
        }));
        each
    });
    assert_eq!(got, want, "the column beside every tenant's blocks");
    let cursors = trace.counters().get("store.column read block cursors").copied().unwrap_or(0);
    assert!(
        cursors <= 64,
        "a read of one tenant's column beside {blocks} blocks of ten thousand tenants took {cursors} block \
         cursor(s): it read every tenant's blocks in each of its windows"
    );
    // A SHORT READ ASKS ITS OWN BLOCKS ALONE (ledger L-2104's review): a read
    // of a few keys' column asked every block of the segment for its rows in
    // the span.
    let (lo, hi) = (body(2_100), body(2_104));
    let part: Vec<(Vec<u8>, Vec<u8>)> = want.iter().filter(|(b, _)| *b >= lo && *b < hi).cloned().collect();
    let (got, trace) = with_trace(|| {
        let mut each = Vec::new();
        store.scan_column_range_with(&prefix(), &lo, Some(&hi), COLUMN, u64::MAX, usize::MAX, &mut |b, v| {
            each.push((b.to_vec(), v.to_vec()));
        });
        each.sort_by(|a, b| a.0.cmp(&b.0));
        each.dedup_by(|later, first| later.0 == first.0);
        each
    });
    assert_eq!(got, part, "the column of four keys");
    let examined = trace.counters().get("store.span blocks examined").copied().unwrap_or(0);
    assert!(
        examined <= 8,
        "a read of four keys' column beside {blocks} blocks of ten thousand tenants examined {examined} block(s) \
         for rows in its span: it asked every block of the segment"
    );
}

/// A COLUMN READ OVER A STORE COMPACTED TO ONE RESIDENT SEGMENT ASKS ITS OWN
/// BLOCKS ALONE (the review of ledger L-2104; owner item 48). A `--data-dir`
/// server's store, or an embedded database's, after a full compaction is one
/// resident segment holding a block of every tenant's partition and
/// signature. Its unordered column reads and reads of presence take the
/// resident pass, which asked every block of the segment for its rows in the
/// span: ten thousand blocks asked for one tenant's columnar aggregate. It
/// asks the blocks whose keys meet the span, found by their key spans.
#[test]
fn a_column_read_over_one_resident_segment_beside_ten_thousand_tenants_asks_its_own_blocks_alone() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let store = Store::new();
    for i in 0..N {
        let v = (i % 7 != 3).then_some(i64::from(i));
        store.put(&prefix(), &body(i), StoredValue::Plain(record(v, i))).expect("seed");
    }
    for realm in 2..10_002u32 {
        let other = KeyPrefix { realm: Realm(realm), ..prefix() };
        for i in 0..64u32 {
            store.put(&other, &body(i), StoredValue::Plain(small(i))).expect("another tenant's row");
        }
    }
    store.seal().expect("seal");
    store.compact_all();
    let (blocks, _) = store.columnar_stats();
    assert!(blocks >= 10_000, "the premise: the segment holds every tenant's blocks, {blocks}");
    assert_eq!(store.segment_count(), 1, "the premise: one segment");
    assert_eq!(store.resident_segment_count(), 1, "the premise: it is resident");
    let want = reference(&store, u64::MAX);
    let (got, trace) = with_trace(|| store.scan_column_at(&prefix(), &[], COLUMN, u64::MAX));
    assert_eq!(got, want, "the column beside every tenant's blocks");
    let asked = trace.counters().get("store.resident column read blocks asked").copied().unwrap_or(0);
    assert!(asked > 0, "the premise: the read took the resident pass");
    assert!(
        asked <= 8,
        "an unordered read of one tenant's column over one resident segment of {blocks} blocks asked {asked} \
         block(s) for its rows in the span: it asked every block of the store"
    );
    let presence: Vec<Vec<u8>> = want.iter().map(|(b, _)| b.clone()).collect();
    let (got, trace) =
        with_trace(|| store.scan_column_presence_at(&prefix(), &[], None, COLUMN, u64::MAX, usize::MAX));
    assert_eq!(got, Some(presence), "the column's presence beside every tenant's blocks");
    let asked = trace.counters().get("store.resident column read blocks asked").copied().unwrap_or(0);
    assert!(asked > 0, "the premise: the read of presence took the resident pass");
    assert!(
        asked <= 8,
        "a read of one tenant's column's presence over one resident segment of {blocks} blocks asked {asked} \
         block(s): it asked every block of the store"
    );
}

/// A STORE VECTOR INDEX BUILT OVER LARGE RECORDS READS ITS PROPERTY AS A
/// COLUMN, NOT EVERY RECORD (ledger L-2099). Its build read every record of
/// the group into memory first, whether it carried the property or not, and
/// held them all while it built; it reads the property as a column streams,
/// a window of the paged segment at a time, and indexes every row as before.
#[test]
fn a_store_vector_index_build_reads_its_property_as_a_column_not_every_record() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("vector");
    let store = Store::new();
    for i in 0..N {
        let mut r = Record::new();
        r.set(PropertyId(COLUMN), encode_f32_vector(&[1.0 + (i % 5) as f32, 1.0, 0.5]));
        r.set(PropertyId(2), string(&format!("{i:08}{}", "b".repeat(BODY_BYTES))));
        store.put(&prefix(), &body(i), StoredValue::Plain(r.encode())).expect("seed");
    }
    let _cache = store.into_paged(dir.path(), 1 << 20).expect("into_paged");
    store.set_span_window_blocks(4);
    let _ = take_column_scan_rows_peak();
    let (idx, trace) = with_trace(|| VectorIndex::build(&store, &prefix(), PropertyId(COLUMN), store.now_ts()));
    let peak = take_column_scan_rows_peak();
    assert_eq!(idx.len(), N as usize, "every row indexed");
    assert_eq!(idx.dim(), 3);
    assert_eq!(
        trace.counters().get("store.scan rows resolved").copied().unwrap_or(0),
        0,
        "the build read every record of the group into memory first"
    );
    assert!(peak <= u64::from(N / 20), "the build's read of {N} rows of {BODY_BYTES} bytes held {peak} rows at once");
}

/// A COLUMN READ BESIDE MORE OF THE TAIL THAN A WINDOW TAKES HOLDS A WINDOW
/// OF IT (ledger L-2102). The read resolved every one of the write tail's
/// rows of its span, decrypted and owned, into a map before it read a
/// segment, and a tail that never seals — a loaded server's, in every a build run —
/// holds every version written since the start: a read over the node
/// partition held them all, once a read. It reads the tail a window at a
/// time as it reads a paged segment, a window ending where its copy of the
/// tail does, and answers as a scan of the records does, by value and by
/// presence, ordered and not, with the copy-out on and off.
#[test]
fn a_column_read_beside_more_of_the_tail_than_a_window_takes_holds_a_window_of_it() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("tail-window");
    let (store, _cache) = paged(&dir);
    // Every third row changed in the tail: some three thousand versions.
    for i in (0..N).step_by(3) {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(Some(-i64::from(i)), i))).expect("change");
    }
    churn(&store, 1);
    let tail = store.tail_versions() as u64;
    assert!(tail > 3_000, "the premise: the tail holds {tail} versions over the span");
    // A window's copy of the tail: 256 rows, and four blocks of the segment.
    const TAKES: u64 = 256;
    store.set_tail_copyout_cap(TAKES as usize);
    store.set_span_window_blocks(4);
    for copyout in [true, false] {
        store.set_tail_span_copyout(copyout);
        let want = reference(&store, u64::MAX);
        let _ = take_column_scan_rows_peak();
        let mut each = Vec::new();
        assert!(store.scan_column_each(&prefix(), &[], COLUMN, u64::MAX, &mut |_| true, &mut |b, v| {
            each.push((b.to_vec(), v.to_vec()));
        }));
        let peak = take_column_scan_rows_peak();
        assert_eq!(each, want, "the column handed over once a key, copy-out {copyout}");
        assert!(
            peak <= TAKES + u64::from(N / 20),
            "a column read beside {tail} tail version(s) held {peak} rows at once, copy-out {copyout}: it held \
             every tail row of its span, not a window's {TAKES}"
        );
        let _ = take_column_scan_rows_peak();
        assert_eq!(store.scan_column_at(&prefix(), &[], COLUMN, u64::MAX), want, "unordered, copy-out {copyout}");
        let peak = take_column_scan_rows_peak();
        assert!(peak <= TAKES + u64::from(N / 20), "an unordered read held {peak} rows at once, copy-out {copyout}");
        let presence: Vec<Vec<u8>> = want.iter().map(|(b, _)| b.clone()).collect();
        assert_eq!(
            store.scan_column_presence_at(&prefix(), &[], None, COLUMN, u64::MAX, usize::MAX),
            Some(presence),
            "presence, copy-out {copyout}"
        );
    }
    store.set_tail_span_copyout(true);
    store.set_tail_copyout_cap(65_536);
}

/// A COLUMN READ OF THE WRITE TAIL IS TOLD THE COLUMN, NOT THE RECORDS
/// (ledger L-2116). A window took its tail rows with their whole version
/// chains and told its look every property of every version: a read of one
/// small column over wide records still in the tail was charged the records,
/// and past its statement's share declined to the per-member gather, or was
/// refused, at a fraction of it. Every third row of the paged segment's
/// records of 2 KB changed in the tail, a thousand more added past its last,
/// and every sixth of them all written again; a read of the
/// small column, with the tail's copy and with its latch, is told no more
/// than its paged windows and its column hold, and answers as a scan of the
/// records does, now and at the point between the two rounds of writes.
#[test]
fn a_column_read_of_the_write_tail_is_told_the_column_not_the_records() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("tail-cut");
    let (store, _cache) = paged(&dir);
    for i in (0..N).step_by(3) {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(Some(-i64::from(i)), i))).expect("change");
    }
    // And a thousand rows past the segment's last, in the tail alone: where
    // no paged block ends a window, the tail's rows fill it.
    for i in N..N + 1_000 {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(Some(i64::from(i)), i))).expect("added");
    }
    let between = store.now_ts();
    for i in (0..N + 1_000).step_by(6) {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(Some(i64::from(i) * 7), i))).expect("again");
    }
    const TAKES: u64 = 256;
    store.set_tail_copyout_cap(TAKES as usize);
    store.set_span_window_blocks(4);
    for copyout in [true, false] {
        store.set_tail_span_copyout(copyout);
        for ts in [u64::MAX, between] {
            let want = reference(&store, ts);
            let mut most = 0u64;
            let mut got = Vec::new();
            let end = store.scan_column_range_with_until(
                &prefix(),
                &body(0),
                None,
                COLUMN,
                ts,
                usize::MAX,
                &mut |held| {
                    most = most.max(held);
                    true
                },
                &mut |b, v| got.push((b.to_vec(), v.to_vec())),
            );
            assert!(matches!(end, ColumnScanEnd::Done(_)), "the read ended {end:?}, copy-out {copyout}");
            assert_eq!(difference(&got, &want), None, "the column at {ts}, copy-out {copyout}");
            // A window of four paged blocks of 2 KB records, and the column
            // of up to 256 tail rows: well under a quarter of a mebibyte.
            // Whole, the 256 tail rows alone are half a mebibyte or more.
            assert!(
                most <= 256 << 10,
                "a read of a small column beside {TAKES} tail rows a window was told {most} bytes held at once, \
                 copy-out {copyout}, at {ts}: the tail rows' records, not their column"
            );
        }
    }
    store.set_tail_span_copyout(true);
    store.set_tail_copyout_cap(65_536);
}

/// A COLUMN READ OVER A TIERED STORE IN MEMORY ANSWERS AS A SCAN DOES (ledger
/// L-2101). A store none of whose segments pages compacts its young segments
/// into one whose common rows are column blocks, beside a base it keeps
/// whole, whose rows of the same keys are in row form. The resident read let
/// any row-form row shadow every block row of its key, so it answered the
/// base's older value of every key the young segments changed, and the
/// base's value of a key whose newer row lacks the property. Each read, by
/// value and by presence, ordered and not, answers the newest generation's
/// at three points in time.
#[test]
fn a_column_read_over_a_tiered_store_in_memory_answers_as_a_scan_does() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let store = Store::new();
    for i in 0..N {
        let v = (i % 7 != 3).then_some(i64::from(i));
        store.put(&prefix(), &body(i), StoredValue::Plain(record(v, i))).expect("seed");
    }
    // The base: every row in row form, sealed and never compacted.
    store.seal().expect("seal");
    let base = store.now_ts();
    // Young segments: a run of the base's keys changed, a run with the
    // column taken off, and rows past the base's end.
    for i in 2_000..2_300u32 {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(Some(-i64::from(i)), i))).expect("change");
    }
    for i in 2_300..2_400u32 {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(None, i))).expect("column taken off");
    }
    store.seal().expect("seal");
    for i in N..N + 300 {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(Some(i64::from(i)), i))).expect("add");
    }
    store.seal().expect("seal");
    let young = store.now_ts();
    store.compact();
    assert_eq!(store.segment_count(), 2, "the premise: the base kept, the young segments merged");
    assert_eq!(store.resident_segment_count(), 2, "the premise: no segment pages");
    assert!(store.columnar_stats().0 > 0, "the premise: the merged segment holds column blocks");
    // A few versions in the tail over both.
    for i in (2_100..2_200u32).step_by(10) {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(Some(7), i))).expect("tail");
    }
    for ts in [u64::MAX, young, base] {
        let want = reference(&store, ts);
        assert_eq!(store.scan_column_at(&prefix(), &[], COLUMN, ts), want, "the column at {ts}");
        let mut each = Vec::new();
        assert!(store.scan_column_each(&prefix(), &[], COLUMN, ts, &mut |_| true, &mut |b, v| {
            each.push((b.to_vec(), v.to_vec()));
        }));
        assert_eq!(each, want, "the column in key order at {ts}");
        let (lo, hi) = (body(1_900), body(2_500));
        let part: Vec<(Vec<u8>, Vec<u8>)> = want.iter().filter(|(b, _)| *b >= lo && *b < hi).cloned().collect();
        let mut visited = Vec::new();
        store.scan_column_range_with(&prefix(), &lo, Some(&hi), COLUMN, ts, usize::MAX, &mut |b, v| {
            visited.push((b.to_vec(), v.to_vec()));
        });
        // The first a key is handed is its value.
        visited.sort_by(|a, b| a.0.cmp(&b.0));
        visited.dedup_by(|later, first| later.0 == first.0);
        assert_eq!(visited, part, "a part of the column visited at {ts}");
        let presence: Vec<Vec<u8>> = part.iter().map(|(b, _)| b.clone()).collect();
        assert_eq!(
            store.scan_column_presence_at(&prefix(), &lo, Some(&hi), COLUMN, ts, usize::MAX),
            Some(presence),
            "a part's presence at {ts}"
        );
    }
}

/// How `got` differs from `want`, both in key order: the rows each holds and
/// the first key where they part, its values shortened. `None` when equal.
fn difference(got: &[(Vec<u8>, Vec<u8>)], want: &[(Vec<u8>, Vec<u8>)]) -> Option<String> {
    let short = |r: Option<&(Vec<u8>, Vec<u8>)>| {
        r.map_or("nothing".to_string(), |(k, v)| format!("{k:?} = {} byte(s) {:?}…", v.len(), &v[..v.len().min(12)]))
    };
    let at = (0..got.len().max(want.len())).find(|&i| got.get(i) != want.get(i))?;
    Some(format!(
        "{} row(s) where a scan answers {}; the first to differ, row {at}: {} where a scan answers {}",
        got.len(),
        want.len(),
        short(got.get(at)),
        short(want.get(at))
    ))
}

/// A SEAL AND A COMPACTION BETWEEN TWO WINDOWS CHANGE NO ROW A WALK ANSWERS
/// (ledgers L-2095, L-2102). Each window takes its own part of the write
/// tail, beside the sealed set the walk reads: a seal moves the tail's
/// versions into a new segment between two windows, and a compaction merges
/// the young segments, and the windows after read the new set. A span walk
/// and a column read, each standing at its window edges while the store seals
/// and compacts, answer what a scan of the records answers at the walk's
/// point in time, with the copy-out on and off.
///
/// No reader pins that point (ledger L-2095's review): the warm's builds, a
/// count store's rebuild and an autocommit read walk unpinned. Keys the walk
/// has yet to reach are written again after its point, between the first
/// seal and the compaction: a key the first seal moved out of the tail, one
/// it deleted there, and one it added past the base's end. A compaction that
/// retired at the clock kept only their newer versions, and the windows read
/// over its output answered the base's older value, the deleted row live, and
/// no added row at all.
#[test]
fn a_seal_and_a_compaction_between_two_windows_change_no_row_a_walk_answers() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for copyout in [true, false] {
        let dir = TmpDir::new("seal-between");
        let (store, _cache) = paged(&dir);
        churn(&store, 1);
        store.set_span_window_blocks(4);
        store.set_tail_copyout_cap(64);
        store.set_tail_span_copyout(copyout);
        // Keys near the span's end, each with a version in the tail at the
        // walk's point: one `churn` changed, one it deleted, one it added.
        let late = [body(9_999), body(9_922), body(N + 105)];
        for (round, read) in ["a span walk", "a column read"].into_iter().enumerate() {
            // The walk's point in time, which nothing pins.
            let at = store.now_ts();
            let want = reference(&store, at);
            let want_rows: Vec<(Vec<u8>, Vec<u8>)> = store.scan_at(&prefix(), at);
            // At the third edge of the walk the tail is sealed; at the fifth,
            // the late keys are written again; at the sixth, the young
            // segments are sealed and compacted.
            let edges = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let (hooked, e, late) = (store.clone(), std::sync::Arc::clone(&edges), late.clone());
            store.set_span_window_hook(Some(std::sync::Arc::new(move || {
                match e.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                    2 => {
                        hooked.seal().expect("a seal between two windows");
                    }
                    4 => {
                        hooked
                            .put(&prefix(), &body(9), StoredValue::Plain(record(Some(-9), 9)))
                            .expect("a write between two windows");
                        // As many versions as the first seal moved, so the
                        // compaction merges both seals' segments: it merges
                        // the newest alone beside one more than twice its
                        // size.
                        churn(&hooked, 9);
                        for (i, k) in late.iter().enumerate() {
                            hooked
                                .put(&prefix(), k, StoredValue::Plain(record(Some(77_000 + i as i64), 1)))
                                .expect("a late key written after the walk's point");
                        }
                    }
                    5 => {
                        hooked.seal().expect("a second seal");
                        // The log released past every version, as a
                        // server's checkpoints release it: a log kept
                        // whole holds a compaction's watermark below its
                        // oldest record, for the change feed's window.
                        hooked.truncate_log_below(u64::MAX);
                        hooked.compact();
                    }
                    _ => {}
                }
            })));
            if round == 0 {
                let mut rows = Vec::new();
                store.for_each_span(&prefix(), &[], at, &mut |b, v| {
                    rows.push((b.to_vec(), v.to_vec()));
                    true
                });
                assert!(edges.load(std::sync::atomic::Ordering::SeqCst) > 6, "the premise: {read} crossed its edges");
                if let Some(wrong) = difference(&rows, &want_rows) {
                    panic!("{read} across a seal and a compaction, copy-out {copyout}, at its point: {wrong}");
                }
            } else {
                let mut each = Vec::new();
                assert!(store.scan_column_each(&prefix(), &[], COLUMN, at, &mut |_| true, &mut |b, v| {
                    each.push((b.to_vec(), v.to_vec()));
                }));
                assert!(edges.load(std::sync::atomic::Ordering::SeqCst) > 6, "the premise: {read} crossed its edges");
                if let Some(wrong) = difference(&each, &want) {
                    panic!("{read} across a seal and a compaction, copy-out {copyout}, at its point: {wrong}");
                }
            }
            store.set_span_window_hook(None);
            // Versions in the tail again for the next walk, the late keys'
            // among them.
            churn(&store, 2 + round as i64);
        }
    }
}

/// A WINDOW OF FEWER THAN 1,024 KEYS IS TOLD TO ITS LOOK (ledger L-2108). A
/// streamed read asked its look before each window with only what it held
/// back, and within a window every 1,024 keys: a window of fewer — a paged
/// segment's wide records, a few to a block — was read, held and let go of
/// with its look never told its bytes, so the statement it ran for was
/// charged none of them. The look is told each window's bytes once it is
/// read, and a look that refuses them ends the read before an entry of that
/// window is handed over.
#[test]
fn a_window_of_fewer_than_1024_keys_is_told_to_its_look_with_its_bytes() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("told");
    let (store, _cache) = paged(&dir);
    store.set_span_window_blocks(4);
    let (mut most, mut looks) = (0u64, 0u64);
    let complete = store.scan_column_each(
        &prefix(),
        &[],
        COLUMN,
        u64::MAX,
        &mut |held| {
            looks += 1;
            most = most.max(held);
            true
        },
        &mut |_, _| {},
    );
    assert!(complete, "the read ran to its end");
    assert!(
        most >= BODY_BYTES as u64,
        "a read of windows of a few dozen {BODY_BYTES}-byte records was never told a window's bytes: the most its \
         look was told was {most} bytes, over {looks} look(s)"
    );
    let mut handed = 0u64;
    let complete = store.scan_column_each(
        &prefix(),
        &[],
        COLUMN,
        u64::MAX,
        &mut |held| held < BODY_BYTES as u64,
        &mut |_, _| handed += 1,
    );
    assert!(!complete, "a read whose look refused a window's bytes ran on to its end");
    assert_eq!(handed, 0, "a read whose look refused its first window's bytes handed over {handed} entries of it");
}

/// [`ROWS`] rows whose column holds a string of [`WIDE_BYTES`] each, in one
/// resident segment, compacted into column blocks when `compacted` says so.
fn wide(compacted: bool) -> Store {
    let store = Store::new();
    for i in 0..ROWS {
        let mut r = Record::new();
        r.set(PropertyId(COLUMN), string(&format!("{i:08}{}", "w".repeat(WIDE_BYTES))));
        store.put(&prefix(), &body(i), StoredValue::Plain(r.encode())).expect("seed");
    }
    store.seal().expect("seal");
    if compacted {
        store.compact_all();
    }
    store
}

/// Rows of [`wide`]: far fewer than the 1,024 rows between two looks.
const ROWS: u32 = 96;

/// The bytes of each of [`wide`]'s column values: half a mebibyte.
const WIDE_BYTES: usize = 512 << 10;

/// A COLUMN READ OF WIDE VALUES LOOKS AT ITS CALLER EVERY MEBIBYTE, HOWEVER
/// FEW ROWS (ledger L-2056, build 1032). Counted in rows alone, a read
/// asked its look every 1,024 rows: over a column of values of a megabyte
/// each, once a gigabyte, and on a loaded server a statement's sweep over two such
/// columns held 3,243 MB against a share of 819 MB before its look refused
/// it. Each read here, ordered and unordered, over row-form rows and column
/// blocks, of 96 values of half a mebibyte, asks its look at least once each
/// mebibyte handed over, and one that stops at its third look is handed no
/// more than three mebibytes and a value besides.
#[test]
fn a_column_read_of_wide_values_looks_at_its_caller_every_mebibyte_however_few_rows() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for compacted in [false, true] {
        let store = wide(compacted);
        let total = u64::from(ROWS) * WIDE_BYTES as u64;
        let want = total / engram_store::SCAN_LOOK_BYTES;
        for ordered in [true, false] {
            let mut looks = 0u64;
            let mut look = |_held: u64| {
                looks += 1;
                true
            };
            let mut handed = 0u64;
            let mut take = |_: &[u8], v: &[u8]| handed += v.len() as u64;
            if ordered {
                assert!(store.scan_column_each(&prefix(), &[], COLUMN, u64::MAX, &mut look, &mut take));
            } else {
                let end = store.scan_column_range_with_until(
                    &prefix(),
                    &body(0),
                    None,
                    COLUMN,
                    u64::MAX,
                    usize::MAX,
                    &mut look,
                    &mut take,
                );
                assert!(matches!(end, ColumnScanEnd::Done(_)), "{end:?}");
            }
            assert!(handed >= total, "the read handed over {handed} bytes of {total}");
            assert!(
                looks >= want,
                "a read of {ROWS} values of {WIDE_BYTES} bytes asked its look {looks} time(s), not once a mebibyte \
                 ({want}) (compacted: {compacted}, ordered: {ordered})"
            );
            let (mut asked, mut stopped_at) = (0u32, 0u64);
            let mut look = |_held: u64| {
                asked += 1;
                asked < 3
            };
            let mut take = |_: &[u8], v: &[u8]| stopped_at += v.len() as u64;
            if ordered {
                assert!(!store.scan_column_each(&prefix(), &[], COLUMN, u64::MAX, &mut look, &mut take));
            } else {
                let end = store.scan_column_range_with_until(
                    &prefix(),
                    &body(0),
                    None,
                    COLUMN,
                    u64::MAX,
                    usize::MAX,
                    &mut look,
                    &mut take,
                );
                assert_eq!(end, ColumnScanEnd::Stopped);
            }
            assert!(
                stopped_at <= 3 * engram_store::SCAN_LOOK_BYTES + 2 * WIDE_BYTES as u64,
                "a read its third look stopped was handed {stopped_at} bytes (compacted: {compacted}, ordered: \
                 {ordered})"
            );
        }
    }
}
