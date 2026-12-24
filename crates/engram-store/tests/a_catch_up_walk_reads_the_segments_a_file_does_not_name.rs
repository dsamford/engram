#![allow(clippy::disallowed_methods)]
//! The catch-up walk an older derived sidecar is adopted by reads the tail
//! and every segment the file does not name, and is refused past its bound
//! (ledger L-2208).
//!
//! A sidecar records the segments of the set it was written over. A start
//! that adopts it over a set that has moved on records what the other
//! segments hold above the file's stamp (`Store::newest_above_within` with
//! `Walked::AllBut`): each key's newest version, from the segments sealed or
//! young-merged after the file and from the tail, and nothing from the
//! segments it names. The walk holds each key it finds until its end, so it
//! takes a bound, past which it answers that it was refused and the file's
//! structures are rebuilt.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{Store, StoredValue, Walked};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-catch-up-walk-{tag}-{}-{}",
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

fn prefix() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn key(i: u32) -> Vec<u8> {
    format!("row-{i:05}").into_bytes()
}

/// The span of the graph whose rows the segments hold: its realm and
/// namespace, eight bytes, to the next.
fn span() -> (Vec<u8>, Option<Vec<u8>>) {
    let at = (1u64 << 32) | 1;
    (at.to_be_bytes().to_vec(), Some((at + 1).to_be_bytes().to_vec()))
}

/// Write `value` under rows `from..to`, then seal and spill them into a
/// segment of their own.
fn segment(store: &Store, dir: &Path, cache: &Arc<engram_store::paged::BlockCache>, from: u32, to: u32, value: &str) {
    for i in from..to {
        store.put(&prefix(), &key(i), StoredValue::Plain(value.as_bytes().to_vec())).expect("put");
    }
    store.seal();
    store.spill_sealed_into_reporting(dir, cache).expect("spill");
}

/// The rows the walk finds above `above`, by number, with whether each is
/// live; `None` when the walk was refused.
fn walk(store: &Store, above: u64, walked: Walked<'_>) -> Option<Vec<(u32, bool)>> {
    let (lo, hi) = span();
    let mut found = Vec::new();
    let whole = store.newest_above_within(&lo, hi.as_deref(), above, walked, |k, _, live| {
        let name = String::from_utf8_lossy(k);
        let at = name.rfind("row-").expect("a row's key");
        found.push((name[at + 4..at + 9].parse::<u32>().expect("a row's number"), live));
    });
    found.sort_unstable();
    whole.then_some(found)
}

/// THE WALK READS THE TAIL AND EVERY SEGMENT THE FILE DOES NOT NAME. Two
/// segments a file names, at whose newest commit it is stamped; then a
/// segment that rewrites one of their rows, deletes another and adds three,
/// and a row in the tail: the walk finds those six, each key's newest
/// version, and none of the rows only the named segments hold.
#[test]
fn the_walk_reads_the_tail_and_every_segment_the_file_does_not_name() {
    let dir = Dir::new("reads");
    let (store, cache) = Store::open_paged_dir(&dir.0, 1 << 20).expect("open paged");
    segment(&store, &dir.0, &cache, 0, 20, "a");
    segment(&store, &dir.0, &cache, 20, 40, "a");
    let (lo, hi) = span();
    let named: BTreeSet<u64> = store.segments_within(&lo, hi.as_deref()).iter().map(|s| s.seq).collect();
    assert_eq!(named.len(), 2, "the premise: two segments the file names");
    let stamp = store.sealed_newest_within(&lo, hi.as_deref()).expect("their newest commit");
    store.put(&prefix(), &key(5), StoredValue::Plain(b"b".to_vec())).expect("put");
    store.delete(&prefix(), &key(25));
    for i in 100..103 {
        store.put(&prefix(), &key(i), StoredValue::Plain(b"b".to_vec())).expect("put");
    }
    store.seal();
    store.spill_sealed_into_reporting(&dir.0, &cache).expect("spill");
    store.put(&prefix(), &key(200), StoredValue::Plain(b"c".to_vec())).expect("put");
    assert_eq!(
        walk(&store, stamp, Walked::AllBut(&named, usize::MAX)),
        Some(vec![(5, true), (25, false), (100, true), (101, true), (102, true), (200, true)]),
        "the walk of what the file does not name"
    );
    assert_eq!(walk(&store, stamp, Walked::TailAlone), Some(vec![(200, true)]), "the tail alone");
    // Naming nothing, it reads every segment: nothing of the first two is
    // above the stamp, so it finds the same six.
    assert_eq!(walk(&store, stamp, Walked::AllBut(&BTreeSet::new(), usize::MAX)).map(|f| f.len()), Some(6));
}

/// PAST ITS BOUND THE WALK IS REFUSED. Five keys above the stamp in the
/// segment the file does not name: a walk that may hold five finds them, and
/// one that may hold four answers that it was refused.
#[test]
fn past_its_bound_the_walk_is_refused() {
    let dir = Dir::new("bound");
    let (store, cache) = Store::open_paged_dir(&dir.0, 1 << 20).expect("open paged");
    segment(&store, &dir.0, &cache, 0, 20, "a");
    let (lo, hi) = span();
    let named: BTreeSet<u64> = store.segments_within(&lo, hi.as_deref()).iter().map(|s| s.seq).collect();
    let stamp = store.sealed_newest_within(&lo, hi.as_deref()).expect("its newest commit");
    segment(&store, &dir.0, &cache, 100, 105, "b");
    assert_eq!(walk(&store, stamp, Walked::AllBut(&named, 5)).map(|f| f.len()), Some(5), "at its bound");
    assert_eq!(walk(&store, stamp, Walked::AllBut(&named, 4)), None, "past its bound, the walk was not refused");
}
