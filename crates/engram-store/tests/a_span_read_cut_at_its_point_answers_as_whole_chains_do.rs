//! A span read that copies one version of each key answers as one over whole
//! chains does (ledger L-2460).
//!
//! The span walk and the column scan copy, of each key of a window, from the
//! write tail and from each paged segment, the version a read at their point
//! takes: the newest at or below it, a tombstone included, or none where
//! every version of the key in that source is newer. A source holding no
//! version of a key at or below the point leaves the key to the sources
//! after it, as that source's whole chain of the key does. Here a history
//! of puts, deletes and records lacking the column, across paged and
//! resident segments and the tail, is read at every point it passed
//! through, by every span read, at window widths and tail copies from the
//! narrowest to the default, copied out and borrowed; and each answer is
//! the one each key's whole history gives: its newest version at or below
//! the point.

use std::collections::BTreeMap;

use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::record::{PropertyId, Record};
use engram_store::{SPAN_WINDOW_BLOCKS, Store, StoredValue};

/// A temp directory that cleans up after itself.
struct TmpDir(std::path::PathBuf);
impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-span-cut-{tag}-{}-{}",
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

/// A record: the column `v` (none for `None`) and `pad` bytes of another
/// property, so a 16 KiB block holds a few keys and a window of one block
/// cuts the span.
fn record(v: Option<i64>, pad: usize) -> Vec<u8> {
    let mut r = Record::new();
    if let Some(v) = v {
        r.set(PropertyId(COLUMN), int64(v));
    }
    r.set(PropertyId(2), string(&"q".repeat(pad)));
    r.encode()
}

/// A seeded xorshift: the history is the same on every run.
struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// Each key's every version, oldest first: its commit stamp and its record,
/// or `None` for a tombstone.
type History = BTreeMap<u32, Vec<(u64, Option<Vec<u8>>)>>;

/// `ops` writes over `keys` keys: a put of a record (a fifth of them lacking
/// the column), or a delete, a sixth of the time.
fn write(store: &Store, history: &mut History, rng: &mut Rng, keys: u32, ops: usize) {
    for _ in 0..ops {
        let k = rng.below(u64::from(keys)) as u32;
        let version = if rng.below(6) == 0 {
            (store.delete(&prefix(), &body(k)), None)
        } else {
            let v = (rng.below(5) != 0).then(|| rng.below(1 << 40) as i64);
            let r = record(v, rng.below(2_400) as usize);
            (store.put(&prefix(), &body(k), StoredValue::Plain(r.clone())).expect("put"), Some(r))
        };
        history.entry(k).or_default().push(version);
    }
}

/// Each live key's record at `ts`, from its whole history: its newest version
/// at or below `ts`, a key whose newest there is a tombstone, or that has
/// none there, absent.
fn records_at(history: &History, ts: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
    history
        .iter()
        .filter_map(|(k, versions)| {
            let (_, v) = versions.iter().rev().find(|(at, _)| *at <= ts)?;
            v.clone().map(|r| (body(*k), r))
        })
        .collect()
}

/// [`records_at`] as a column: each live key's value of [`COLUMN`], a record
/// lacking it absent.
fn column_at(history: &History, ts: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
    records_at(history, ts)
        .into_iter()
        .filter_map(|(k, r)| {
            let rec = Record::decode(&r).expect("a record");
            rec.get(PropertyId(COLUMN)).map(|v| (k, v.to_vec()))
        })
        .collect()
}

/// The span reads that copy at `ts`, each against the whole history: the
/// walk by value and by key, over the span and over a part of it; the column
/// scan by value, unbudgeted and budgeted, and by presence. `what` names the
/// state in a failure.
fn reads_answer_the_history(store: &Store, history: &History, ts: u64, what: &str) {
    let records = records_at(history, ts);
    let bodies: Vec<Vec<u8>> = records.iter().map(|(k, _)| k.clone()).collect();
    let column = column_at(history, ts);
    let present: Vec<Vec<u8>> = column.iter().map(|(k, _)| k.clone()).collect();

    let mut got: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    store.for_each_span(&prefix(), &[], ts, &mut |k, v| {
        got.push((k.to_vec(), v.to_vec()));
        true
    });
    assert!(got == records, "{what}, at {ts}: the walk by value answered {} rows, the history {}", got.len(), records.len());

    let mut got: Vec<Vec<u8>> = Vec::new();
    store.for_each_key_span(&prefix(), &[], ts, &mut |k| {
        got.push(k.to_vec());
        true
    });
    assert!(got == bodies, "{what}, at {ts}: the walk by key answered {} keys, the history {}", got.len(), bodies.len());

    // A part of the span, from the history's tenth key to its thirtieth.
    let (from, to) = (body(10), body(30));
    let part: Vec<(Vec<u8>, Vec<u8>)> =
        records.iter().filter(|(k, _)| *k >= from && *k < to).cloned().collect();
    let mut got: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    store.for_each_range(&prefix(), &[], &from, Some(&to), ts, &mut |k, v| {
        got.push((k.to_vec(), v.to_vec()));
        true
    });
    assert!(got == part, "{what}, at {ts}: the walk of a part by value answered {} rows, the history {}", got.len(), part.len());
    let mut got: Vec<Vec<u8>> = Vec::new();
    store.for_each_key_range(&prefix(), &[], &from, Some(&to), ts, &mut |k| {
        got.push(k.to_vec());
        true
    });
    let part_keys: Vec<Vec<u8>> = part.iter().map(|(k, _)| k.clone()).collect();
    assert!(got == part_keys, "{what}, at {ts}: the walk of a part by key answered {} keys", got.len());

    let mut got: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let n = store.scan_column_range_with(&prefix(), &[], None, COLUMN, ts, usize::MAX, &mut |k, v| {
        got.push((k.to_vec(), v.to_vec()));
    });
    assert_eq!(n, Some(column.len() as u64), "{what}, at {ts}: the column scan's count");
    assert!(got == column, "{what}, at {ts}: the column scan answered {} values, the history {}", got.len(), column.len());

    // Budgeted: it holds what it finds back until it knows it will not
    // decline, and a budget past every key never declines.
    let mut got: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let n = store.scan_column_range_with(&prefix(), &[], None, COLUMN, ts, 10_000, &mut |k, v| {
        got.push((k.to_vec(), v.to_vec()));
    });
    assert_eq!(n, Some(column.len() as u64), "{what}, at {ts}: the budgeted column scan's count");
    assert!(got == column, "{what}, at {ts}: the budgeted column scan answered {} values", got.len());

    let got = store.scan_column_presence_at(&prefix(), &[], None, COLUMN, ts, usize::MAX);
    assert!(got.as_ref() == Some(&present), "{what}, at {ts}: the presence scan answered {:?} keys", got.map(|g| g.len()));
}

/// Every point from before the first write to the clock, at three ways of
/// reading: the default window and tail copy; a window of one block and a
/// tail copy of three rows; and that, the tail borrowed under its latches.
fn every_point_reads_the_history(store: &Store, history: &History, what: &str) {
    let now = store.now_ts();
    for (way, blocks, cap, copyout) in [
        ("default", SPAN_WINDOW_BLOCKS, 65_536, true),
        ("narrow, copied out", 1, 3, true),
        ("narrow, borrowed", 1, 3, false),
    ] {
        store.set_span_window_blocks(blocks);
        store.set_tail_copyout_cap(cap);
        store.set_tail_span_copyout(copyout);
        for ts in 0..=now {
            reads_answer_the_history(store, history, ts, &format!("{what} ({way})"));
        }
    }
    store.set_span_window_blocks(SPAN_WINDOW_BLOCKS);
    store.set_tail_copyout_cap(65_536);
    store.set_tail_span_copyout(true);
}

/// A RANDOM HISTORY READ AT EVERY POINT, AS ITS SOURCES GROW: one paged
/// segment and the tail; two paged and the tail; two paged, two resident and
/// the tail; and those four segments with no tail. Every span read answers,
/// at every point, what each key's whole history does.
#[test]
fn a_random_history_reads_at_every_point_as_its_whole_chains_answer() {
    let dir = TmpDir::new("history");
    let store = Store::new();
    let mut history = History::new();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    const KEYS: u32 = 40;
    write(&store, &mut history, &mut rng, KEYS, 90);
    let cache = store.into_paged(dir.path(), 64 << 20).expect("into_paged");
    write(&store, &mut history, &mut rng, KEYS, 60);
    assert!(store.tail_versions() > 0, "the premise: the tail holds versions");
    every_point_reads_the_history(&store, &history, "one paged segment and the tail");
    store.seal().expect("seal");
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    write(&store, &mut history, &mut rng, KEYS, 60);
    every_point_reads_the_history(&store, &history, "two paged segments and the tail");
    store.seal().expect("seal");
    write(&store, &mut history, &mut rng, KEYS, 50);
    store.seal().expect("seal");
    write(&store, &mut history, &mut rng, KEYS, 40);
    assert_eq!(store.segment_count(), 4, "the premise: four segments");
    assert_eq!(store.resident_segment_count(), 2, "the premise: two of them resident");
    every_point_reads_the_history(&store, &history, "two paged segments, two resident and the tail");
    store.seal().expect("seal");
    assert_eq!(store.tail_versions(), 0, "the premise: no tail");
    every_point_reads_the_history(&store, &history, "five segments, no tail");
    let versions: usize = history.values().map(Vec::len).sum();
    let tombstones: usize = history.values().flatten().filter(|(_, v)| v.is_none()).count();
    assert!(tombstones > 20 && versions > 250, "the premise: {versions} versions, {tombstones} of them tombstones");
}

/// A READ AT AN OLD POINT TAKES THE VERSION THAT POINT SEES. A view taken
/// before a key was rewritten many times, and its later versions sealed and
/// paged beside the one it reads: every span read through the view answers
/// the version at its point, not the newest; and the store itself, the
/// newest.
#[test]
fn a_read_at_an_old_point_takes_the_version_that_point_sees() {
    let dir = TmpDir::new("view");
    let store = Store::new();
    for i in 0..30u32 {
        store.put(&prefix(), &body(i), StoredValue::Plain(record(Some(i64::from(i)), 100))).expect("put");
    }
    let cache = store.into_paged(dir.path(), 64 << 20).expect("into_paged");
    store.put(&prefix(), &body(7), StoredValue::Plain(record(Some(-1), 100))).expect("put");
    let then = store.now_ts();
    let view = store.as_of(then).expect("a view");
    for s in 0..2_000 {
        store.put(&prefix(), &body(7), StoredValue::Plain(record(Some(s), 100))).expect("put");
    }
    store.seal().expect("seal");
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    store.put(&prefix(), &body(7), StoredValue::Plain(record(Some(5_000), 100))).expect("put");
    for (who, at, seven) in [("the view", &view, -1i64), ("the store", &store, 5_000)] {
        let mut want: Vec<(Vec<u8>, Vec<u8>)> =
            (0..30u32).map(|i| (body(i), record(Some(i64::from(i)), 100))).collect();
        want[7].1 = record(Some(seven), 100);
        let ts = at.now_ts();
        let mut got: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        at.for_each_span(&prefix(), &[], ts, &mut |k, v| {
            got.push((k.to_vec(), v.to_vec()));
            true
        });
        assert!(got == want, "{who}: the walk answered {} rows, row 7 the version at its point: {}", got.len(), got.get(7) == want.get(7));
        let column: Vec<(Vec<u8>, Vec<u8>)> = (0..30u32)
            .map(|i| (body(i), int64(if i == 7 { seven } else { i64::from(i) })))
            .collect();
        assert_eq!(at.scan_column_at(&prefix(), &[], COLUMN, ts), column, "{who}: the column scan");
        assert_eq!(at.get(&prefix(), &body(7)), Some(record(Some(seven), 100)), "{who}: the point read");
    }
    drop(view);
}

/// A TOMBSTONE NEWEST AT A POINT DELETES THE KEY THERE. A key written, paged,
/// then deleted and written again in one later paged segment: read between
/// its delete and its rewrite the key is gone, not its older value from the
/// older segment; below the delete, the older value; at the rewrite, the new.
/// And the same with the delete and the rewrite in the tail.
#[test]
fn a_tombstone_newest_at_a_point_deletes_the_key_there() {
    for in_tail in [false, true] {
        let dir = TmpDir::new("tombstone");
        let store = Store::new();
        for i in 0..20u32 {
            store.put(&prefix(), &body(i), StoredValue::Plain(record(Some(i64::from(i)), 1_500))).expect("put");
        }
        let cache = store.into_paged(dir.path(), 64 << 20).expect("into_paged");
        let gone = store.delete(&prefix(), &body(9));
        let back = store.put(&prefix(), &body(9), StoredValue::Plain(record(Some(99), 1_500))).expect("put");
        let later = store.put(&prefix(), &body(19), StoredValue::Plain(record(Some(190), 1_500))).expect("put");
        if !in_tail {
            store.seal().expect("seal");
            store.spill_sealed_into(dir.path(), &cache).expect("spill");
            assert_eq!(store.tail_versions(), 0, "the premise: no tail");
        }
        let mut history = History::new();
        for i in 0..20u32 {
            history.insert(i, vec![(0, Some(record(Some(i64::from(i)), 1_500)))]);
        }
        history.get_mut(&9).expect("9").extend([(gone, None), (back, Some(record(Some(99), 1_500)))]);
        history.get_mut(&19).expect("19").push((later, Some(record(Some(190), 1_500))));
        for ts in [gone - 1, gone, back - 1, back, store.now_ts()] {
            reads_answer_the_history(&store, &history, ts, &format!("the tombstone (in the tail: {in_tail})"));
        }
        let mut got: Vec<Vec<u8>> = Vec::new();
        store.for_each_key_span(&prefix(), &[], gone, &mut |k| {
            got.push(k.to_vec());
            true
        });
        assert!(!got.contains(&body(9)), "at its delete the key is gone (in the tail: {in_tail})");
    }
}

/// A TAIL HOLDING MORE OF THE SPAN THAN ITS COPY TAKES, ITS ROWS NEWER THAN
/// THE READ, IS WALKED ONCE. A paged segment of 300 keys, a view at its
/// point, and then most keys written again and some added, into the tail,
/// spread over its shards; read through the view with a tail copy of four
/// rows a window, every row the tail holds has nothing at the view's point:
/// each window still takes the rows it walked, its edge where its copy
/// ended, and the windows partition the span, every key once, as the
/// segment holds it. Read at the clock, every key at its newest.
#[test]
fn a_tail_of_rows_newer_than_the_read_past_its_copy_cap_is_walked_once() {
    let dir = TmpDir::new("tail-cap");
    let store = Store::new();
    for i in 0..300u32 {
        store.put(&prefix(), &body(i * 7), StoredValue::Plain(record(Some(i64::from(i)), 40))).expect("put");
    }
    let _cache = store.into_paged(dir.path(), 64 << 20).expect("into_paged");
    let then = store.now_ts();
    let view = store.as_of(then).expect("a view");
    for i in 0..300u32 {
        if i % 10 != 3 {
            store.put(&prefix(), &body(i * 7), StoredValue::Plain(record(Some(-i64::from(i)), 40))).expect("put");
        }
        if i % 25 == 0 {
            store.delete(&prefix(), &body(i * 7 + 1));
            store.put(&prefix(), &body(i * 7 + 2), StoredValue::Plain(record(Some(1), 40))).expect("added");
        }
    }
    assert!(store.tail_versions() > 250, "the premise: the tail holds most of the span");
    for copyout in [true, false] {
        store.set_tail_copyout_cap(4);
        store.set_span_window_blocks(1);
        store.set_tail_span_copyout(copyout);
        let mut got: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        view.for_each_span(&prefix(), &[], then, &mut |k, v| {
            got.push((k.to_vec(), v.to_vec()));
            true
        });
        let want: Vec<(Vec<u8>, Vec<u8>)> =
            (0..300u32).map(|i| (body(i * 7), record(Some(i64::from(i)), 40))).collect();
        assert!(
            got == want,
            "through the view (copied out: {copyout}): {} rows, {} keys distinct, where the segment holds 300",
            got.len(),
            got.iter().map(|(k, _)| k).collect::<std::collections::BTreeSet<_>>().len()
        );
        let column: Vec<(Vec<u8>, Vec<u8>)> = (0..300u32).map(|i| (body(i * 7), int64(i64::from(i)))).collect();
        assert_eq!(view.scan_column_at(&prefix(), &[], COLUMN, then), column, "the column through the view");
        let mut newest: Vec<(Vec<u8>, i64)> = Vec::new();
        store.for_each_span(&prefix(), &[], store.now_ts(), &mut |k, v| {
            let rec = Record::decode(v).expect("a record");
            let c = rec.get(PropertyId(COLUMN)).expect("the column");
            newest.push((k.to_vec(), i64::from_le_bytes(c[1..9].try_into().expect("8 bytes"))));
            true
        });
        let mut want: Vec<(Vec<u8>, i64)> = Vec::new();
        for i in 0..300u32 {
            want.push((body(i * 7), if i % 10 != 3 { -i64::from(i) } else { i64::from(i) }));
            if i % 25 == 0 {
                want.push((body(i * 7 + 2), 1));
            }
        }
        assert!(newest == want, "at the clock (copied out: {copyout}): {} rows of {}", newest.len(), want.len());
    }
    drop(view);
}
