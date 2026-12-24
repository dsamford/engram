#![allow(clippy::disallowed_methods)]
//! A young merge writes the segments sealed after the base and leaves the
//! base as it is (ledger L-2143).
//!
//! A full paged compaction merges every segment into a new base, so each one
//! writes the whole store: on a loaded server about 27 GB, to retire a few thousand
//! versions, every compaction. A young merge merges only the segments sealed
//! after the base, the newest full compaction's output, into one segment named
//! for the range it supersedes, and swaps and unlinks those alone. Every row
//! reads as before, in the process and after a reopen; a tombstone over a
//! version in the base is kept until the fold.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{Store, StoredValue, young_segment_name};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-young-merge-{tag}-{}-{}",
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

/// Write `value` under rows `from..to`, then seal and spill them into a
/// segment of their own.
fn segment(store: &Store, dir: &Path, cache: &Arc<engram_store::paged::BlockCache>, from: u32, to: u32, value: &str) {
    for i in from..to {
        store.put(&prefix(), &key(i), StoredValue::Plain(value.as_bytes().to_vec())).expect("put");
    }
    store.seal();
    store.spill_sealed_into_reporting(dir, cache).expect("spill");
}

/// The segment files in `dir`, by name.
fn segment_files(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .expect("read the directory")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("seg-") && n.ends_with(".seg"))
        .collect();
    out.sort();
    out
}

/// A store whose base, a full compaction's output, holds `a` under rows 0
/// to 1,999 and `a2` over 0 to 999, and whose young segments above it hold
/// `b` over 0 to 49, `c` over 25 to 74 and `d` under 3,000 to 3,049. Its
/// base's file name.
fn based(dir: &Path) -> (Store, Arc<engram_store::paged::BlockCache>, String) {
    let (store, cache) = Store::open_paged_dir(dir, 1 << 20).expect("open paged");
    segment(&store, dir, &cache, 0, 2000, "a");
    segment(&store, dir, &cache, 0, 1000, "a2");
    store.compact_paged_to_dir(dir, &cache).expect("the base");
    let files = segment_files(dir);
    assert_eq!(files.len(), 1, "the premise: the base alone: {files:?}");
    assert!(files[0].ends_with("-full.seg"), "the premise: a full compaction's output: {files:?}");
    let base = files[0].clone();
    segment(&store, dir, &cache, 0, 50, "b");
    segment(&store, dir, &cache, 25, 75, "c");
    segment(&store, dir, &cache, 3000, 3050, "d");
    (store, cache, base)
}

/// What row `i` reads once every segment is in.
fn expected(i: u32) -> Option<&'static str> {
    match i {
        25..=74 => Some("c"),
        0..=24 => Some("b"),
        75..=999 => Some("a2"),
        1000..=1999 => Some("a"),
        3000..=3049 => Some("d"),
        _ => None,
    }
}

fn reads_as_written(store: &Store, what: &str) {
    for i in (0..2100).chain(2990..3060) {
        let got = store.get(&prefix(), &key(i));
        assert_eq!(
            got.as_deref(),
            expected(i).map(str::as_bytes),
            "{what}: row {i} reads {:?}",
            got.as_ref().map(|v| String::from_utf8_lossy(v).into_owned())
        );
    }
}

/// A YOUNG MERGE WRITES THE YOUNG SEGMENTS ALONE AND LEAVES THE BASE. The
/// three segments above the base become one, named for the range they were,
/// its file a fraction of the base's; the base's file is the same file,
/// untouched; every row reads as before, and again after a reopen.
#[test]
fn a_young_merge_writes_the_young_segments_alone_and_leaves_the_base() {
    let dir = Dir::new("alone");
    let (store, cache, base) = based(&dir.0);
    let base_path = dir.0.join(&base);
    let base_meta = std::fs::metadata(&base_path).expect("the base's file");
    let tiers = store.tiers();
    assert_eq!(tiers.base_bytes, Some(base_meta.len()), "the base's bytes: {tiers:?}");
    assert_eq!(tiers.young, 3, "three young segments: {tiers:?}");
    let young_files = segment_files(&dir.0).into_iter().filter(|n| *n != base).collect::<Vec<_>>();
    assert_eq!(young_files.len(), 3, "the premise: three young segment files: {young_files:?}");
    let merged = store.compact_paged_young(&dir.0, &cache).expect("the young merge");
    assert!(merged.is_some(), "the young merge merged nothing");
    let files = segment_files(&dir.0);
    assert_eq!(files.len(), 2, "the base and the young merge's output: {files:?}");
    assert!(files.contains(&base), "the base's file is gone: {files:?}");
    let out = files.iter().find(|n| **n != base).expect("the young merge's output").clone();
    let first: u64 = young_files[0]
        .trim_start_matches("seg-")
        .trim_end_matches(".seg")
        .parse()
        .expect("a young segment's number");
    assert!(
        out.contains("-young-") && out.ends_with(&young_segment_name(0, first)[24..]),
        "the output is not named for the range it supersedes, from {first}: {out}"
    );
    let after = std::fs::metadata(&base_path).expect("the base's file, after");
    assert_eq!(after.len(), base_meta.len(), "the base's file changed size");
    assert_eq!(after.modified().ok(), base_meta.modified().ok(), "the base's file was written");
    let out_bytes = std::fs::metadata(dir.0.join(&out)).expect("the output").len();
    assert!(
        out_bytes * 4 < base_meta.len(),
        "the young merge wrote {out_bytes} bytes, against a base of {}: it wrote the base again",
        base_meta.len()
    );
    assert_eq!(store.segment_count(), 2);
    assert_eq!(store.tiers().young, 1, "one young segment after the merge");
    reads_as_written(&store, "after the young merge");
    drop(store);
    let (store, _) = Store::open_paged_dir(&dir.0, 1 << 20).expect("reopen");
    assert_eq!(segment_files(&dir.0), files, "the reopen changed the directory");
    reads_as_written(&store, "after a reopen");
}

/// A TOMBSTONE OVER THE BASE IS KEPT BY A YOUNG MERGE AND GOES AT THE FOLD.
/// A row the base holds, deleted in a young segment: the young merge keeps
/// the tombstone, since the base under it still holds the row, and the row
/// reads absent before and after a reopen. The fold, a full compaction,
/// takes the base and purges the tombstone with it.
#[test]
fn a_tombstone_over_the_base_is_kept_by_a_young_merge_and_goes_at_the_fold() {
    let dir = Dir::new("tombstone");
    let (store, cache, _) = based(&dir.0);
    store.delete(&prefix(), &key(1500));
    store.seal();
    store.spill_sealed_into_reporting(&dir.0, &cache).expect("spill");
    assert!(store.get(&prefix(), &key(1500)).is_none(), "the premise: the delete");
    store.compact_paged_young(&dir.0, &cache).expect("the young merge").expect("merged");
    assert!(store.get(&prefix(), &key(1500)).is_none(), "the young merge purged a tombstone the base's row is under");
    let (ratio, _) = store.tombstone_ratio();
    assert!(ratio > 0.0, "the young merge kept no tombstone");
    drop(store);
    let (store, cache) = Store::open_paged_dir(&dir.0, 1 << 20).expect("reopen");
    assert!(store.get(&prefix(), &key(1500)).is_none(), "the deleted row read again after a reopen");
    store.compact_paged_to_dir(&dir.0, &cache).expect("the fold");
    assert!(store.get(&prefix(), &key(1500)).is_none(), "the fold resurfaced the deleted row");
    let (ratio, _) = store.tombstone_ratio();
    assert_eq!(ratio, 0.0, "the fold kept the tombstone");
    assert_eq!(segment_files(&dir.0).len(), 1, "the fold left more than the new base");
}

/// WITH NO BASE, OR ONE YOUNG SEGMENT, A YOUNG MERGE MERGES NOTHING. A store
/// no full compaction has written has no base to merge above; one young
/// segment is already one.
#[test]
fn with_no_base_or_one_young_segment_a_young_merge_merges_nothing() {
    let dir = Dir::new("nothing");
    let (store, cache) = Store::open_paged_dir(&dir.0, 1 << 20).expect("open paged");
    segment(&store, &dir.0, &cache, 0, 100, "a");
    segment(&store, &dir.0, &cache, 0, 50, "b");
    assert_eq!(store.tiers().base_bytes, None, "the premise: no base");
    let before = segment_files(&dir.0);
    assert_eq!(store.compact_paged_young(&dir.0, &cache).expect("no merge"), None, "merged with no base");
    assert_eq!(segment_files(&dir.0), before, "a young merge with no base changed the directory");
    store.compact_paged_to_dir(&dir.0, &cache).expect("the base");
    segment(&store, &dir.0, &cache, 100, 110, "c");
    let before = segment_files(&dir.0);
    assert_eq!(store.compact_paged_young(&dir.0, &cache).expect("no merge"), None, "merged one young segment");
    assert_eq!(segment_files(&dir.0), before, "a young merge of one segment changed the directory");
}

/// A SEGMENT SEALED WHILE A YOUNG MERGE RUNS is carried past its output, and
/// its file stays: the merge took the set it found, and a seal after that is
/// newer than every input.
#[test]
fn a_segment_sealed_while_a_young_merge_runs_is_carried_past_its_output() {
    let dir = Dir::new("carried");
    let (store, cache, base) = based(&dir.0);
    let (sealer, once) = (store.clone(), Arc::new(AtomicBool::new(false)));
    let o = Arc::clone(&once);
    store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
        if phase == "compaction merged" && !o.swap(true, Ordering::Relaxed) {
            sealer.put(&prefix(), &key(4000), StoredValue::Plain(b"e".to_vec())).expect("put");
            sealer.seal();
        }
    })));
    store.compact_paged_young(&dir.0, &cache).expect("the young merge").expect("merged");
    store.set_phase_hook(None);
    assert!(once.load(Ordering::Relaxed), "the premise: a seal while the merge ran");
    assert_eq!(store.segment_count(), 3, "the base, the output and the segment sealed meanwhile");
    assert_eq!(store.get(&prefix(), &key(4000)).as_deref(), Some(&b"e"[..]), "the row sealed meanwhile");
    reads_as_written(&store, "after a young merge a seal ran beside");
    store.spill_sealed_into_reporting(&dir.0, &cache).expect("spill");
    drop(store);
    let (store, _) = Store::open_paged_dir(&dir.0, 1 << 20).expect("reopen");
    assert!(segment_files(&dir.0).contains(&base), "the base is gone after the reopen");
    assert_eq!(store.get(&prefix(), &key(4000)).as_deref(), Some(&b"e"[..]), "the row sealed meanwhile, reopened");
    reads_as_written(&store, "reopened");
}
