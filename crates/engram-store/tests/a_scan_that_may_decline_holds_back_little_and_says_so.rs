//! A column read that may still decline holds its entries back until it has
//! ended, in little more than their bytes, tells its look what that takes,
//! and answers as a read that hands each entry over at once (ledger L-2722).
//!
//! The held entries stood in two allocations each and a list of them, 72
//! bytes and more for the 17 of an integer's entry, and the look was told the
//! 17: five reads of a label of 870,000 nodes at once held several hundred
//! megabytes that no statement's meter counted.

use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::record::{PropertyId, Record};
use engram_store::{ColumnScanEnd, Store, StoredValue};

/// A temp directory that cleans up after itself.
struct TmpDir(std::path::PathBuf);
impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-held-back-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
}
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The property read.
const COLUMN: u32 = 1;

type Entries = Vec<(Vec<u8>, Vec<u8>)>;

fn prefix() -> KeyPrefix {
    KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) }
}

/// A node's id as its key's body.
fn body(i: u64) -> Vec<u8> {
    i.to_be_bytes().to_vec()
}

fn int64(v: i64) -> Vec<u8> {
    let mut out = vec![Tag::INT64.byte()];
    out.extend_from_slice(&v.to_le_bytes());
    out
}

fn string(len: usize, i: u64) -> Vec<u8> {
    let mut out = vec![Tag::STRING.byte()];
    out.extend_from_slice(&u32::try_from(len).expect("a test's length").to_le_bytes());
    out.extend((0..len).map(|at| b'a' + u8::try_from((at as u64 + i) % 26).expect("under 26")));
    out
}

/// Values of many lengths: no text at all, short, and larger than the
/// memory a read holds back at once.
fn mixed(i: u64) -> Vec<u8> {
    match i % 500 {
        0 => string(300_000, i),
        1 => string(4_096, i),
        2 => string(4_097, i),
        3 => string(20_000, i),
        n if n % 5 == 0 => string(0, i),
        n if n % 5 == 1 => string(40, i),
        _ => int64(i64::try_from(i).expect("small")),
    }
}

fn put(store: &Store, i: u64, value: Option<Vec<u8>>) {
    let mut r = Record::new();
    if let Some(v) = value {
        r.set(PropertyId(COLUMN), v);
    }
    r.set(PropertyId(2), int64(7));
    store.put(&prefix(), &body(i), StoredValue::Plain(r.encode())).expect("put");
}

/// `n` rows in two segments in memory, the even ones in the first and the
/// odd in the second, and nothing in the tail: a read of it is merged, and
/// holds no window of its own.
fn two_segments(n: u64, value: &dyn Fn(u64) -> Option<Vec<u8>>) -> Store {
    let store = Store::new();
    for start in [0, 1] {
        for i in (start..n).step_by(2) {
            put(&store, i, value(i));
        }
        store.seal().expect("seal");
    }
    assert_eq!(store.segment_count(), 2, "the premise: two segments");
    assert_eq!(store.tail_versions(), 0, "the premise: an empty tail");
    store
}

/// How the read ended, what it handed over, and the most its look was told.
fn read(store: &Store, ts: u64, budget: usize, beside: &mut dyn FnMut(u32)) -> (ColumnScanEnd<u64>, Entries, u64) {
    let (mut most, mut looks, mut got) = (0u64, 0u32, Entries::new());
    let end = store.scan_column_range_with_until(
        &prefix(),
        &[],
        None,
        COLUMN,
        ts,
        budget,
        &mut |held| {
            most = most.max(held);
            looks += 1;
            beside(looks);
            true
        },
        &mut |b, v| got.push((b.to_vec(), v.to_vec())),
    );
    (end, got, most)
}

/// The column as a scan of every record answers it at `ts`.
fn reference(store: &Store, ts: u64) -> Entries {
    let mut out: Entries = store
        .scan_at(&prefix(), ts)
        .into_iter()
        .filter_map(|(k, v)| {
            let rec = Record::decode(&v).expect("a record");
            rec.get(PropertyId(COLUMN)).map(|v| (k, v.to_vec()))
        })
        .collect();
    out.sort();
    out
}

/// The first entry that differs, by its place, not the entries themselves:
/// some are of 300 KB.
fn first_difference(got: &[(Vec<u8>, Vec<u8>)], want: &[(Vec<u8>, Vec<u8>)]) -> Option<usize> {
    (0..got.len().max(want.len())).find(|&i| got.get(i) != want.get(i))
}

/// THE ANSWER IS THE ONE OF A READ THAT HOLDS NOTHING BACK: over a paged
/// segment, over two segments in memory, with versions in the tail, by value
/// and by presence, values of every length and rows that lack the column.
#[test]
fn a_read_that_may_decline_answers_as_one_that_may_not() {
    const N: u64 = 6_000;
    let value = |i: u64| (i % 7 != 3).then(|| mixed(i));
    let dir = TmpDir::new("answers");
    let paged = Store::new();
    for i in 0..N {
        put(&paged, i, value(i));
    }
    let _cache = paged.into_paged(&dir.0, 1 << 20).expect("into_paged");
    for (shape, store) in [("a paged segment", paged), ("two segments", two_segments(N, &value))] {
        for tail in [false, true] {
            if tail {
                for i in (0..N).step_by(11) {
                    put(&store, i, (i % 2 == 0).then(|| mixed(i + 1)));
                }
                for i in (5..N).step_by(101) {
                    store.delete(&prefix(), &body(i));
                }
                for i in N..N + 50 {
                    put(&store, i, Some(mixed(i)));
                }
            }
            let want = reference(&store, u64::MAX);
            assert!(want.len() as u64 > N / 2, "the premise: most rows hold the column");
            for budget in [usize::MAX, 10 * N as usize] {
                let (end, got, _) = read(&store, u64::MAX, budget, &mut |_| {});
                assert_eq!(end, ColumnScanEnd::Done(want.len() as u64), "{shape}, tail {tail}, budget {budget}");
                assert_eq!(first_difference(&got, &want), None, "the column of {shape}, tail {tail}, budget {budget}");
                let keys: Vec<Vec<u8>> = want.iter().map(|(k, _)| k.clone()).collect();
                assert_eq!(
                    store.scan_column_presence_at(&prefix(), &[], None, COLUMN, u64::MAX, budget),
                    Some(keys),
                    "the keys of {shape}, tail {tail}, budget {budget}"
                );
            }
        }
    }
}

/// A READ THAT DECLINES AT ITS LAST ENTRY HANDS NOTHING OVER, and one whose
/// budget holds the last answers in full.
#[test]
fn a_read_that_declines_at_its_last_entry_hands_nothing_over() {
    const N: u64 = 5_000;
    let store = two_segments(N, &|i| Some(mixed(i)));
    let (end, got, _) = read(&store, u64::MAX, N as usize - 1, &mut |_| {});
    assert_eq!(end, ColumnScanEnd::Declined, "a budget of one entry less than the column");
    assert_eq!(got.len(), 0, "a declined read handed entries over");
    assert_eq!(store.scan_column_presence_at(&prefix(), &[], None, COLUMN, u64::MAX, N as usize - 1), None);
    let (end, got, _) = read(&store, u64::MAX, N as usize, &mut |_| {});
    assert_eq!(end, ColumnScanEnd::Done(N), "a budget of the column's own length");
    assert_eq!(first_difference(&got, &reference(&store, u64::MAX)), None);
}

/// THE LOOK IS TOLD WHAT HOLDING BACK TAKES, and that is little more than
/// the entries. Told the keys and values alone it was told 17 bytes an
/// entry here; each takes two more for its lengths, and the piece in hand
/// its unused room.
#[test]
fn the_look_is_told_what_is_held_back_and_that_is_little_more_than_the_entries() {
    const N: u64 = 20_000;
    let store = two_segments(N, &|i| Some(int64(i64::try_from(i).expect("small"))));
    let (_, _, at_once) = read(&store, u64::MAX, usize::MAX, &mut |_| {});
    assert_eq!(at_once, 0, "the premise: over two segments in memory a read that may not decline holds nothing");
    let (end, _, told) = read(&store, u64::MAX, 4 * N as usize, &mut |_| {});
    assert_eq!(end, ColumnScanEnd::Done(N));
    // The last look comes within 1,024 entries of the end.
    let least = (N - 1_024) * 19;
    assert!(told >= least, "told {told} bytes held back at the most, less than the {least} its entries take");
    let most = N * 19 + (256 << 10) + (4 << 10);
    assert!(told <= most, "told {told} bytes held back at the most for {N} integers, more than {most}");
}

/// THE VERSION READ IS THE ONE THE READ BEGAN AT, whatever is written and
/// sealed beside it while its entries are held back.
#[test]
fn writes_and_seals_beside_a_read_change_nothing_it_held_back() {
    const N: u64 = 6_000;
    let dir = TmpDir::new("beside");
    let paged = Store::new();
    for i in 0..N {
        put(&paged, i, Some(mixed(i)));
    }
    let _cache = paged.into_paged(&dir.0, 1 << 20).expect("into_paged");
    for (shape, store) in [("a paged segment", paged), ("two segments", two_segments(N, &|i| Some(mixed(i))))] {
        let ts = store.now_ts();
        let want = reference(&store, ts);
        let mut wrote = 0u32;
        let (end, got, _) = read(&store, ts, 20 * N as usize, &mut |look| {
            if wrote < 12 {
                for i in (u64::from(look)..N).step_by(97) {
                    put(&store, i, Some(int64(-1)));
                }
                store.delete(&prefix(), &body(N - 1 - u64::from(look)));
                if look % 4 == 0 {
                    store.seal().expect("seal");
                }
                wrote += 1;
            }
        });
        assert!(wrote >= 4, "the premise: {shape} was written to beside the read, {wrote} time(s)");
        assert_eq!(end, ColumnScanEnd::Done(want.len() as u64), "{shape}");
        assert_eq!(first_difference(&got, &want), None, "the column of {shape} as the read began");
        assert_ne!(first_difference(&reference(&store, u64::MAX), &want), None, "the premise: the writes landed");
    }
}
