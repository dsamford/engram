#![allow(clippy::disallowed_methods)]
//! The open reads and serves a size-tiered merge's segment, and removes the
//! inputs its name says it supersedes, a crash between its rename and its
//! swap included (ledger L-2143, the owner's answer of 2026-11-07).
//!
//! A full compaction's output, `seg-<S>-full.seg`, supersedes every segment
//! below `S`, and an open removes those on the strength of the name. A merge
//! of the young segments alone leaves the full output below them as it is,
//! so its output supersedes a range of segment numbers: it is named
//! `seg-<S>-young-<L>.seg` (`engram_store::young_segment_name`), the
//! segments from `L` to below `S`. The owner's answer: the open's rule for
//! that name ships one release before the merge that writes it, so that a
//! rollback from the release that writes it still opens the store. Nothing
//! writes such a file yet: here one is made by hand, by compacting copies of
//! the young segments alone in a directory of their own and naming the
//! output as a young merge would.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{Store, StoredValue, young_segment_name};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-young-segment-{tag}-{}-{}",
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
fn segment(store: &Store, dir: &Path, cache: &std::sync::Arc<engram_store::paged::BlockCache>, from: u32, to: u32, value: &str) {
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

/// What each row should read once the young segments are merged: `a` under
/// rows 0 to 99 (the base), `b` over 0 to 49, `c` over 25 to 74 and new under
/// 100 to 149.
fn expected(i: u32) -> Option<&'static str> {
    match i {
        25..=74 | 100..=149 => Some("c"),
        0..=24 => Some("b"),
        75..=99 => Some("a"),
        _ => None,
    }
}

/// The span of the graph whose rows the segments hold, as a graph names it:
/// its realm and namespace, eight bytes, to the next.
fn span() -> (Vec<u8>, Option<Vec<u8>>) {
    let at = (1u64 << 32) | 1;
    (at.to_be_bytes().to_vec(), Some((at + 1).to_be_bytes().to_vec()))
}

/// A directory whose base segment (0) holds `a`, whose young segments 1 to
/// 3 hold `b`, `c` and the rows 100 to 149, and which holds beside them a
/// size-tiered merge's output of the three, numbered 4 and named as
/// superseding 1 to 3: the state a merge stopped between its output's rename
/// and its swap leaves. What the graph's sealed set was named before the
/// merge, which a derived sidecar written then names.
fn with_a_young_merge(dir: &Path) -> (u64, Option<u64>) {
    let (store, cache) = Store::open_paged_dir(dir, 1 << 20).expect("open paged");
    segment(&store, dir, &cache, 0, 100, "a");
    segment(&store, dir, &cache, 0, 50, "b");
    segment(&store, dir, &cache, 25, 75, "c");
    for i in 100..150 {
        store.put(&prefix(), &key(i), StoredValue::Plain(b"c".to_vec())).expect("put");
    }
    store.seal();
    store.spill_sealed_into_reporting(dir, &cache).expect("spill");
    let (lo, hi) = span();
    let named = (store.sealed_set_id_within(&lo, hi.as_deref()), store.sealed_newest_within(&lo, hi.as_deref()));
    drop(store);
    let files = segment_files(dir);
    assert_eq!(files.len(), 4, "the premise: four segments, 0 to 3: {files:?}");
    // The young segments, 1 to 3, merged alone in a directory of their own:
    // its output is numbered 4, past them, and holds what they held.
    let young = Dir::new("merge");
    for name in &files[1..] {
        std::fs::copy(dir.join(name), young.0.join(name)).expect("copy a young segment");
    }
    let (merged, mcache) = Store::open_paged_dir(&young.0, 1 << 20).expect("open the young segments");
    merged.compact_paged_to_dir(&young.0, &mcache).expect("merge the young segments");
    drop(merged);
    let out = segment_files(&young.0);
    assert_eq!(out.len(), 1, "the premise: one merged file: {out:?}");
    assert!(out[0].ends_with("-full.seg"), "the premise: the merge's output: {out:?}");
    std::fs::copy(young.0.join(&out[0]), dir.join(young_segment_name(4, 1))).expect("name it as a young merge's");
    named
}

/// Every row reads as the merge left it.
fn reads_as_merged(store: &Store, what: &str) {
    for i in 0..160 {
        let got = store.get(&prefix(), &key(i));
        assert_eq!(
            got.as_deref(),
            expected(i).map(str::as_bytes),
            "{what}: row {i} reads {:?}",
            got.as_ref().map(|v| String::from_utf8_lossy(v).into_owned())
        );
    }
}

/// A SIZE-TIERED MERGE'S SEGMENT IS READ AND SERVED BY THE OPEN. A directory
/// holding the base segment and a young merge's output, its inputs gone as a
/// swap leaves them, opens to every row as the merge left it, from two
/// segments; the next seal is numbered past the merge's, and the directory
/// opens again the same. Without the rule the young merge's file was not a
/// segment the open knew, and every row the young segments held was gone.
#[test]
fn a_young_merges_output_with_its_inputs_gone_is_opened_and_served() {
    let dir = Dir::new("served");
    with_a_young_merge(&dir.0);
    for name in ["seg-00000000000000000001.seg", "seg-00000000000000000002.seg", "seg-00000000000000000003.seg"] {
        std::fs::remove_file(dir.0.join(name)).expect("the swap unlinked the merge's inputs");
    }
    let (store, cache) = Store::open_paged_dir(&dir.0, 1 << 20).expect("open");
    assert_eq!(store.segment_count(), 2, "the base and the young merge's output");
    reads_as_merged(&store, "opened with the young merge's output");
    // A write after it is numbered past it, and the directory opens again.
    store.put(&prefix(), &key(155), StoredValue::Plain(b"d".to_vec())).expect("put");
    store.seal();
    store.spill_sealed_into_reporting(&dir.0, &cache).expect("spill");
    drop(store);
    let (store, _) = Store::open_paged_dir(&dir.0, 1 << 20).expect("open again");
    assert_eq!(store.segment_count(), 3, "the base, the young merge's output and the write after it");
    assert_eq!(store.get(&prefix(), &key(155)).as_deref(), Some(&b"d"[..]), "the write after the merge");
    for i in (0..150).filter(|i| *i != 155) {
        assert_eq!(store.get(&prefix(), &key(i)).as_deref(), expected(i).map(str::as_bytes), "row {i}, opened again");
    }
}

/// A CRASH BETWEEN A YOUNG MERGE'S RENAME AND ITS SWAP. The directory holds
/// the merge's inputs beside its output: the open removes the inputs the
/// output's name gives, and only those — the base below them stays — and
/// every row reads once, as the merge left it.
#[test]
fn a_young_merges_inputs_left_beside_its_output_are_removed_by_the_open() {
    let dir = Dir::new("crash");
    with_a_young_merge(&dir.0);
    let (store, _) = Store::open_paged_dir(&dir.0, 1 << 20).expect("open");
    let files = segment_files(&dir.0);
    assert_eq!(
        files,
        vec!["seg-00000000000000000000.seg".to_string(), young_segment_name(4, 1)],
        "the open did not remove the young merge's inputs, or removed the base below them"
    );
    assert_eq!(store.segment_count(), 2, "the base and the young merge's output");
    reads_as_merged(&store, "opened after a crash between the merge's rename and its swap");
}

/// A young merge's file whose name supersedes nothing — its first segment
/// at or past its own number — is refused by its name, and no segment is
/// removed.
#[test]
fn a_young_merges_file_naming_an_empty_range_is_refused_and_nothing_removed() {
    let dir = Dir::new("refused");
    with_a_young_merge(&dir.0);
    std::fs::rename(dir.0.join(young_segment_name(4, 1)), dir.0.join(young_segment_name(4, 4))).expect("rename");
    let before = segment_files(&dir.0);
    let err = match Store::open_paged_dir(&dir.0, 1 << 20) {
        Ok(_) => panic!("a young merge's file naming an empty range was opened"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("does not say which segments it supersedes"), "refused, but not by name: {err}");
    assert_eq!(segment_files(&dir.0), before, "a refused open removed a segment");
}

/// A FULL COMPACTION TAKES A YOUNG MERGE'S SEGMENT AS AN INPUT. A store
/// opened over a young merge's output compacts it with the base into one
/// full output, and unlinks the young file with its other inputs: it names
/// the segments it merged, so it is found by its name, and left behind it
/// would hold a second copy of every row the merge kept until the next open.
#[test]
fn a_full_compaction_over_a_young_merges_segment_unlinks_it_with_its_inputs() {
    let dir = Dir::new("compacted");
    with_a_young_merge(&dir.0);
    for name in ["seg-00000000000000000001.seg", "seg-00000000000000000002.seg", "seg-00000000000000000003.seg"] {
        std::fs::remove_file(dir.0.join(name)).expect("the swap unlinked the merge's inputs");
    }
    let (store, cache) = Store::open_paged_dir(&dir.0, 1 << 20).expect("open");
    store.compact_paged_to_dir(&dir.0, &cache).expect("compact");
    let files = segment_files(&dir.0);
    assert_eq!(files.len(), 1, "a full compaction left an input beside its output: {files:?}");
    assert!(files[0].ends_with("-full.seg"), "the full compaction's output: {files:?}");
    reads_as_merged(&store, "compacted over the young merge's output");
    drop(store);
    let (store, _) = Store::open_paged_dir(&dir.0, 1 << 20).expect("open again");
    reads_as_merged(&store, "opened after the full compaction");
}

/// THE SET A YOUNG MERGE'S INPUTS FORMED IS STILL NAMED ONCE THE OPEN
/// REMOVES THEM (the review of ledger L-2143). A derived sidecar written
/// before a merge's stop names the graph's sealed set as it stood: the base
/// and the merge's inputs. The open removes those inputs, and the output
/// holds what they held, so it keeps what each was, as it does for a full
/// compaction's inputs (ledger L-1951): the set before the output is named
/// as the sidecar names it, and its newest commit too, while the set the
/// open found, the output's, is another. Removed unrecorded, a sidecar named
/// for the inputs was refused, and every structure rebuilt at the start.
#[test]
fn the_set_a_young_merges_inputs_formed_is_still_named_once_the_open_removes_them() {
    let dir = Dir::new("vintage");
    let (named, newest) = with_a_young_merge(&dir.0);
    let (store, _) = Store::open_paged_dir(&dir.0, 1 << 20).expect("open");
    let (lo, hi) = span();
    assert_eq!(store.segment_count(), 2, "the premise: the base and the young merge's output");
    assert_ne!(
        store.sealed_set_id_within_at_open(&lo, hi.as_deref()),
        Some(named),
        "the premise: the set the open found, the output's, is not the one its inputs formed"
    );
    assert_eq!(
        store.sealed_set_id_within_before_a_full_output(&lo, hi.as_deref()),
        Some(named),
        "the set as it stood before the young merge is not named as a sidecar written then names it"
    );
    assert_eq!(
        store.sealed_newest_within_before_a_full_output(&lo, hi.as_deref()),
        Some(newest),
        "the newest commit of the set before the young merge"
    );
}
