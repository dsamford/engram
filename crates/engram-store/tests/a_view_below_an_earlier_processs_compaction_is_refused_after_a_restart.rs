//! A point-in-time view is refused below the highest watermark a compaction
//! has retired versions under ([`Store::as_of`]): there a version the view
//! needs may be gone, and its answer would be wrong rather than old. A
//! process keeps that floor in memory, and the open of a `--data-dir`
//! directory seeds it from its log's history floor; the open of a paged
//! directory left it at 0 (ledger L-1921). After a restart, a view below a
//! compaction an earlier process ran over the segments was taken, and read a
//! version that compaction retired as absent, or an older one in its place —
//! `BEGIN {engram.asOf}` with a bookmark from before the restart, which is
//! valid across restarts, answered from it.
//!
//! The floor is seeded at the open from the files a compaction may have
//! written: a full compaction's output, which names the newest commit its
//! merge was given, the deletes it purged included, and a file of a format an
//! earlier build wrote. The commit clock is set past the same commit, so a
//! restart never takes it back below a purged delete. A spilled seal's file
//! holds every version it was sealed with, so a directory no compaction wrote
//! keeps every point across a restart.
//!
//! A file an earlier build wrote does not record where its merge ended, and
//! the open puts the clock past any commit that merge could have purged
//! (ledger L-1948). The commits the log alone held at that start are below
//! the clock, and a full compaction's output, which says it covers every
//! commit up to it, holds them: the next start skips the log's records the
//! segments cover.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::paged::BlockCache;
use engram_store::{AtRest, Store, StoreError, StoredValue};

fn pfx() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::KV,
        partition: Partition(1),
    }
}

const KEY: &[u8] = b"salary";

/// A temp dir that removes itself; unique by pid + a process-local counter.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-view-floor-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The paged directory opened with its WAL, as a server opens it.
fn open(dir: &Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open the paged directory")
}

/// `value` written to [`KEY`], sealed and spilled to a file, as a server's
/// maintenance pass spills: the point it was written at.
fn write_and_spill(store: &Store, dir: &Path, cache: &Arc<BlockCache>, value: &[u8]) -> u64 {
    store.put(&pfx(), KEY, StoredValue::Plain(value.to_vec())).expect("put");
    let at = store.now_ts();
    store.seal();
    store.spill_sealed_into(dir, cache).expect("spill");
    at
}

/// What a view at `at` of the reopened `store` answers for [`KEY`]: refused,
/// or the value it read.
fn view(store: &Store, at: u64) -> Result<Option<Vec<u8>>, StoreError> {
    store.as_of(at).map(|v| v.get(&pfx(), KEY))
}

/// Seal what `store` holds, spill it to a file and checkpoint the log behind
/// it, as a server's maintenance pass does: what was written is then in a
/// segment file only.
fn spill_and_checkpoint(store: &Store, dir: &Path, cache: &Arc<BlockCache>) {
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
}

/// A paged directory whose two spilled segments a full compaction merged,
/// retiring the first value, is reopened. A view at the first value's point
/// is refused, as it was before the restart, never answered from what the
/// compaction left. A point at or after the compaction's newest version, and
/// one written after the compaction, still read exactly.
#[test]
fn a_view_below_what_an_earlier_processs_paged_compaction_retired_is_refused_after_a_restart() {
    let dir = TmpDir::new("compacted");
    let (store, cache) = open(dir.path());
    let first = write_and_spill(&store, dir.path(), &cache, b"100");
    let second = write_and_spill(&store, dir.path(), &cache, b"250");
    assert_eq!(view(&store, first), Ok(Some(b"100".to_vec())), "the control: the first value is read at its point");
    let (retired, _) = store.compact_paged_to_dir(dir.path(), &cache).expect("compact");
    assert!(retired >= 1, "the premise: the compaction retired the first value");
    assert!(
        matches!(view(&store, first), Err(StoreError::SnapshotUnavailable { .. })),
        "the premise: before the restart, a view below the compaction's watermark is refused"
    );
    let third = write_and_spill(&store, dir.path(), &cache, b"400");
    drop(store);

    let (reopened, _cache) = open(dir.path());
    match view(&reopened, first) {
        Err(StoreError::SnapshotUnavailable { .. }) => {}
        Ok(read) => panic!(
            "after a restart, a view below an earlier process's compaction was taken, and read the value it held, \
             100, as {read:?}: the view floor is {}",
            reopened.view_floor()
        ),
        Err(e) => panic!("refused as another failure: {e:?}"),
    }
    assert!(reopened.view_floor() > first, "the restart forgot where the compaction retired versions below");
    // Every point from the compaction's newest version on is still read exactly.
    assert_eq!(view(&reopened, second), Ok(Some(b"250".to_vec())), "a point the compaction kept was refused");
    assert_eq!(view(&reopened, third), Ok(Some(b"400".to_vec())), "a point after the compaction was refused");
}

/// The newest commits a full compaction merged are a delete, which it purges
/// with every version of the key below it: the file it writes holds nothing
/// as new as the delete. Its line is where it retired versions, which is up
/// to the newest commit it merged, purged deletes included, not the newest
/// version it kept. After a restart, and a write and a spill after the
/// compaction, a view at the deleted value's point is refused, as it was
/// before the restart, never answered with the key absent.
#[test]
fn a_view_below_a_delete_an_earlier_processs_compaction_purged_is_refused_after_a_restart() {
    let dir = TmpDir::new("purged");
    let (store, cache) = open(dir.path());
    store.put(&pfx(), b"other", StoredValue::Plain(b"kept".to_vec())).expect("put");
    store.seal();
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    let first = write_and_spill(&store, dir.path(), &cache, b"100");
    let deleted = store.delete(&pfx(), KEY);
    store.seal();
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    assert_eq!(view(&store, first), Ok(Some(b"100".to_vec())), "the control: the value is read at its point");
    let (retired, _) = store.compact_paged_to_dir(dir.path(), &cache).expect("compact");
    assert!(retired >= 2, "the premise: the compaction purged the delete and the value below it");
    assert!(
        matches!(view(&store, first), Err(StoreError::SnapshotUnavailable { .. })),
        "the premise: before the restart, a view below the compaction's watermark is refused"
    );
    store.put(&pfx(), b"later", StoredValue::Plain(b"after".to_vec())).expect("put");
    store.seal();
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    drop(store);

    let (reopened, _cache) = open(dir.path());
    match view(&reopened, first) {
        Err(StoreError::SnapshotUnavailable { .. }) => {}
        Ok(read) => panic!(
            "after a restart, a view below a delete an earlier process's compaction purged was taken, and read the \
             value it held, 100, as {read:?}: the view floor is {}, the delete was at {deleted}",
            reopened.view_floor()
        ),
        Err(e) => panic!("refused as another failure: {e:?}"),
    }
    assert!(
        reopened.view_floor() >= deleted,
        "the restart put the view floor at {}, below the delete the compaction purged at {deleted}",
        reopened.view_floor()
    );
    assert_eq!(view(&reopened, deleted), Ok(None), "a point at the delete reads the key absent, as it was");
}

/// The newest commits are a delete a full compaction purged, and the log was
/// checkpointed behind every spill, as a server checkpoints it: no file and
/// no log record holds a version as new as the delete. A restart sets the
/// commit clock past the newest commit the compaction merged, so the clock
/// never goes back: no write after the restart takes a timestamp from before
/// it, and a point from before it is never answered with what was written
/// after it.
#[test]
fn a_restart_takes_the_clock_past_a_delete_an_earlier_processs_compaction_purged() {
    let dir = TmpDir::new("clock");
    let (store, cache) = open(dir.path());
    store.put(&pfx(), b"other", StoredValue::Plain(b"kept".to_vec())).expect("put");
    spill_and_checkpoint(&store, dir.path(), &cache);
    let first = store.put(&pfx(), KEY, StoredValue::Plain(b"100".to_vec())).expect("put");
    spill_and_checkpoint(&store, dir.path(), &cache);
    let deleted = store.delete(&pfx(), KEY);
    spill_and_checkpoint(&store, dir.path(), &cache);
    let (retired, _) = store.compact_paged_to_dir(dir.path(), &cache).expect("compact");
    assert!(retired >= 2, "the premise: the compaction purged the delete and the value below it");
    assert_eq!(store.now_ts(), deleted, "the premise: the delete is the newest commit");
    drop(store);

    let (reopened, _cache) = open(dir.path());
    assert!(
        reopened.now_ts() >= deleted,
        "after a restart the commit clock is at {}, behind the delete committed at {deleted} before it",
        reopened.now_ts()
    );
    // The output this build wrote says it covers its merge, so the restart
    // sets the clock from it, not past every commit an earlier build's
    // merge could have purged (ledger L-1948).
    assert!(
        reopened.now_ts() <= deleted + 1,
        "this build's full compaction output was taken for one that does not record where its merge ended: the \
         clock moved to {}, from the delete at {deleted}",
        reopened.now_ts()
    );
    let written = reopened.put(&pfx(), b"new", StoredValue::Plain(b"after".to_vec())).expect("put");
    assert!(written > deleted, "a write after the restart took {written}, a timestamp from before it");
    match reopened.as_of(first) {
        Err(StoreError::SnapshotUnavailable { .. }) => {}
        Ok(v) => panic!(
            "a view at {first}, from before the restart, was taken: it read the deleted key as {:?} and the key \
             written after the restart as {:?}",
            v.get(&pfx(), KEY),
            v.get(&pfx(), b"new")
        ),
        Err(e) => panic!("refused as another failure: {e:?}"),
    }
}

/// A full compaction that purged every key it was given writes a file that
/// holds nothing, and still names the newest commit it merged: a restart
/// takes the clock past the delete and refuses a view below it, where a file
/// that named no commit put both at zero.
#[test]
fn a_compaction_that_purged_every_key_still_names_its_newest_commit_at_a_restart() {
    let dir = TmpDir::new("emptied");
    let (store, cache) = open(dir.path());
    let first = store.put(&pfx(), KEY, StoredValue::Plain(b"100".to_vec())).expect("put");
    spill_and_checkpoint(&store, dir.path(), &cache);
    let deleted = store.delete(&pfx(), KEY);
    spill_and_checkpoint(&store, dir.path(), &cache);
    let (_, dropped) = store.compact_paged_to_dir(dir.path(), &cache).expect("compact");
    assert_eq!(dropped, 1, "the premise: the compaction dropped the one key it was given");
    drop(store);

    let (reopened, _cache) = open(dir.path());
    assert_eq!(reopened.get(&pfx(), KEY), None, "the control: the key reads absent");
    assert!(
        reopened.now_ts() >= deleted && reopened.view_floor() >= deleted,
        "after a restart the clock is at {} and the view floor at {}, behind the delete at {deleted}",
        reopened.now_ts(),
        reopened.view_floor()
    );
    assert!(
        matches!(view(&reopened, first), Err(StoreError::SnapshotUnavailable { .. })),
        "a view below the purged delete was taken after the restart"
    );
}

/// Rewrite the full compaction's output at `path` as an earlier build of
/// this release wrote one: format 5 under the same name, its footer naming
/// `kept`, the newest version the merge kept, and nothing saying it names the
/// newest commit the merge was given. Hashed as a store that does not seal
/// hashes a footer. The v5 footer is 136 bytes: seven 8-byte fields (the
/// newest commit the fifth), the index hash (32), the flags (4), the format
/// version (4), the magic (8) and the hash (32) of the 104 before it.
fn rewrite_as_an_earlier_builds_full_output(path: &Path, kept: u64) {
    let mut bytes = std::fs::read(path).expect("read");
    let n = bytes.len();
    let footer = n - 136;
    bytes[footer + 32..footer + 40].copy_from_slice(&kept.to_le_bytes());
    bytes[footer + 88..footer + 92].copy_from_slice(&0u32.to_le_bytes());
    let mut h = blake3::Hasher::new();
    h.update(b"engram-segment-footer-v5\0");
    h.update(&bytes[footer..footer + 104]);
    let hash = *h.finalize().as_bytes();
    bytes[n - 32..].copy_from_slice(&hash);
    std::fs::write(path, &bytes).expect("write");
}

/// The directory's one full compaction's output.
fn full_output(dir: &Path) -> PathBuf {
    let mut full: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with("-full.seg")))
        .collect();
    assert_eq!(full.len(), 1, "the premise: one full compaction's output: {full:?}");
    full.remove(0)
}

/// An earlier build of this release wrote a full compaction's output in this
/// format and under the same name, its footer naming only the newest version
/// the merge kept (ledger L-1948). The newest commits that merge was given
/// were deletes it purged, and the log was checkpointed behind every spill,
/// so nothing in the directory says where its commits ended. A restart still
/// takes the clock past the purged delete and refuses a view below it; so
/// does the restart after it; and once a write after the restart has been
/// compacted, the output this build writes keeps both there.
#[test]
fn a_full_output_an_earlier_build_wrote_still_takes_the_clock_past_the_delete_it_purged() {
    let dir = TmpDir::new("earlier-full");
    let (store, cache) = open(dir.path());
    let kept = store.put(&pfx(), b"other", StoredValue::Plain(b"kept".to_vec())).expect("put");
    spill_and_checkpoint(&store, dir.path(), &cache);
    let first = store.put(&pfx(), KEY, StoredValue::Plain(b"100".to_vec())).expect("put");
    spill_and_checkpoint(&store, dir.path(), &cache);
    let deleted = store.delete(&pfx(), KEY);
    spill_and_checkpoint(&store, dir.path(), &cache);
    let (retired, _) = store.compact_paged_to_dir(dir.path(), &cache).expect("compact");
    assert!(retired >= 2, "the premise: the compaction purged the delete and the value below it");
    assert!(kept < first && first < deleted, "the premise: {kept} < {first} < {deleted}");
    drop(store);
    rewrite_as_an_earlier_builds_full_output(&full_output(dir.path()), kept);

    let (reopened, cache) = open(dir.path());
    assert_eq!(reopened.get(&pfx(), b"other"), Some(b"kept".to_vec()), "the control: the rewritten file reads");
    assert!(
        reopened.now_ts() >= deleted,
        "after a restart the commit clock is at {}, behind the delete committed at {deleted} before it: the file \
         names only the newest version its merge kept, {kept}",
        reopened.now_ts()
    );
    match reopened.as_of(first) {
        Err(StoreError::SnapshotUnavailable { .. }) => {}
        Ok(v) => panic!("a view at {first}, below the purged delete, was taken: it read the key as {:?}", v.get(&pfx(), KEY)),
        Err(e) => panic!("refused as another failure: {e:?}"),
    }
    let written = reopened.put(&pfx(), b"new", StoredValue::Plain(b"after".to_vec())).expect("put");
    assert!(written > deleted, "a write after the restart took {written}, a timestamp from before it");
    let floor = reopened.view_floor();
    assert!(floor >= deleted, "the view floor {floor} is below the purged delete at {deleted}");
    spill_and_checkpoint(&reopened, dir.path(), &cache);
    drop(reopened);

    // The next restart, before any compaction: where the last left them.
    let (again, cache) = open(dir.path());
    assert!(again.now_ts() >= written, "the clock went back to {}, behind {written}", again.now_ts());
    assert!(again.view_floor() >= floor, "the view floor went back to {}, below {floor}", again.view_floor());
    let (_, _) = again.compact_paged_to_dir(dir.path(), &cache).expect("compact");
    drop(again);

    // And after a compaction this build ran over the earlier build's output.
    let (compacted, _cache) = open(dir.path());
    assert!(compacted.now_ts() >= written, "the clock went back to {}, behind {written}", compacted.now_ts());
    assert!(
        matches!(compacted.as_of(first), Err(StoreError::SnapshotUnavailable { .. })),
        "a view below the purged delete was taken after the compaction"
    );
    assert_eq!(compacted.get(&pfx(), b"new"), Some(b"after".to_vec()));
    assert_eq!(compacted.get(&pfx(), KEY), None, "the purged key came back");
}

/// A full compaction this build runs over an earlier build's output before
/// anything is written after the restart: a history purge, which rewrites a
/// directory's one segment. Its merge is given nothing newer than the newest
/// version that file kept, and its output still keeps the clock where the
/// restart put it, past any commit the earlier merge could have purged. The
/// next restart neither puts the clock behind a point the process before it
/// named, nor hands out the purged delete's timestamp again, nor takes a
/// view below it (ledger L-1948).
#[test]
fn a_purge_of_an_earlier_builds_full_output_with_nothing_written_after_the_restart_keeps_the_clock_past_its_delete() {
    let dir = TmpDir::new("earlier-full-purged");
    let (store, cache) = open(dir.path());
    let kept = store.put(&pfx(), b"other", StoredValue::Plain(b"kept".to_vec())).expect("put");
    spill_and_checkpoint(&store, dir.path(), &cache);
    let first = store.put(&pfx(), KEY, StoredValue::Plain(b"100".to_vec())).expect("put");
    spill_and_checkpoint(&store, dir.path(), &cache);
    let deleted = store.delete(&pfx(), KEY);
    spill_and_checkpoint(&store, dir.path(), &cache);
    let (retired, _) = store.compact_paged_to_dir(dir.path(), &cache).expect("compact");
    assert!(retired >= 2, "the premise: the compaction purged the delete and the value below it");
    drop(store);
    rewrite_as_an_earlier_builds_full_output(&full_output(dir.path()), kept);

    let (reopened, cache) = open(dir.path());
    let clock = reopened.now_ts();
    assert!(clock >= deleted, "the premise: the restart put the clock at {clock}, behind the delete at {deleted}");
    reopened.compact_paged_purging(dir.path(), &cache, None).expect("purge");
    drop(reopened);

    let (again, _cache) = open(dir.path());
    assert!(
        again.now_ts() >= clock,
        "after a purge that merged nothing written since the restart, the next restart put the clock at {}, behind \
         {clock}, where the restart before it had put it (the purged delete was at {deleted}, the newest version \
         kept at {kept})",
        again.now_ts()
    );
    let written = again.put(&pfx(), b"new", StoredValue::Plain(b"after".to_vec())).expect("put");
    assert!(written > clock, "a write after the restart took {written}, a timestamp the process before it held");
    match again.as_of(first) {
        Err(StoreError::SnapshotUnavailable { .. }) => {}
        Ok(v) => panic!("a view at {first}, below the purged delete, was taken: it read the key as {:?}", v.get(&pfx(), KEY)),
        Err(e) => panic!("refused as another failure: {e:?}"),
    }
    assert_eq!(again.get(&pfx(), b"other"), Some(b"kept".to_vec()), "the control: the purge kept what was live");
    assert_eq!(again.get(&pfx(), KEY), None, "the purged key came back");
}

/// The control: a directory of spilled seals, which no compaction wrote,
/// holds every version, so after a restart a view at a point from before it
/// reads exactly what that point held.
#[test]
fn a_paged_directory_no_compaction_wrote_keeps_every_point_after_a_restart() {
    let dir = TmpDir::new("spilled");
    let (store, cache) = open(dir.path());
    let first = write_and_spill(&store, dir.path(), &cache, b"100");
    let second = write_and_spill(&store, dir.path(), &cache, b"250");
    drop(store);

    let (reopened, _cache) = open(dir.path());
    assert_eq!(reopened.view_floor(), 0, "a directory no compaction wrote seeded a view floor");
    assert_eq!(view(&reopened, first), Ok(Some(b"100".to_vec())), "a point no compaction passed was refused");
    assert_eq!(view(&reopened, second), Ok(Some(b"250".to_vec())));
}

/// Re-hash every data block of a current-format segment `bytes` as format 4
/// and older hashed one — BLAKE3 of the block's bytes alone — so its footer
/// can be rewritten as an older version's. The blocks are found through the
/// file's own index, which every version lays out alike.
fn rehash_blocks_as_legacy(bytes: &mut [u8]) {
    fn uvarint(b: &[u8], at: &mut usize) -> u64 {
        let (mut v, mut shift) = (0u64, 0);
        loop {
            let byte = b[*at];
            *at += 1;
            v |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return v;
            }
            shift += 7;
        }
    }
    let u64_at = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().expect("8"));
    // The current footer: 136 bytes, the index offset first.
    let footer = bytes.len() - 136;
    let mut at = u64_at(bytes, footer) as usize;
    let n = uvarint(bytes, &mut at);
    let mut blocks = Vec::new();
    for _ in 0..n {
        let klen = uvarint(bytes, &mut at) as usize;
        at += klen;
        blocks.push((u64_at(bytes, at) as usize, u64_at(bytes, at + 8) as usize));
        at += 16;
    }
    for (offset, len) in blocks {
        let h = *blake3::hash(&bytes[offset..offset + len]).as_bytes();
        bytes[offset + len..offset + len + 32].copy_from_slice(&h);
    }
}

/// Rewrite the format-5 segment file at `path` as format 4 wrote it: the
/// index hash and the flags dropped, the version set back to 4, the footer
/// and the blocks hashed as format 4 hashed them.
fn rewrite_as_format_4(path: &Path) {
    let mut bytes = std::fs::read(path).expect("read");
    rehash_blocks_as_legacy(&mut bytes);
    // v5 footer tail: [.. hashed fields (7 x 8) .., index hash(32), flags(4),
    // version(4), magic(8), hash(32)]
    let n = bytes.len();
    let hashed_len = 8 * 7;
    assert!(n > hashed_len + 32 + 4 + 4 + 8 + 32, "a full footer");
    let mut out = bytes[..n - 44 - 36].to_vec();
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&bytes[n - 40..n - 32]); // magic
    let start = out.len() - (hashed_len + 4 + 8);
    let h = blake3::hash(&out[start..]);
    out.extend_from_slice(h.as_bytes());
    std::fs::write(path, &out).expect("write");
}

/// A build before this one named a compaction's output as it named a spilled
/// seal, and wrote format 4 or older: nothing in such a file says whether a
/// compaction retired versions in it. One is taken as a compaction's output,
/// so a view below its newest version is refused after the restart that
/// adopts it, never answered from what that compaction retired.
#[test]
fn a_file_of_an_earlier_format_counts_as_a_compactions_output_at_a_restart() {
    let dir = TmpDir::new("legacy");
    let store = Store::new();
    store.put(&pfx(), KEY, StoredValue::Plain(b"100".to_vec())).expect("put");
    let first = store.now_ts();
    store.put(&pfx(), KEY, StoredValue::Plain(b"250".to_vec())).expect("put");
    store.seal();
    let (retired, _) = store.compact_all();
    assert!(retired >= 1, "the premise: the compaction retired the first value");
    let _cache = store.into_paged(dir.path(), 1 << 20).expect("into_paged");
    drop(store);
    let mut rewritten = 0;
    for entry in std::fs::read_dir(dir.path()).expect("read_dir") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("seg") {
            rewrite_as_format_4(&path);
            rewritten += 1;
        }
    }
    assert_eq!(rewritten, 1, "the premise: the compaction's output is the directory's one file");

    let (reopened, _cache) = Store::open_paged_dir(dir.path(), 1 << 20).expect("a format-4 file opens");
    assert_eq!(reopened.get(&pfx(), KEY), Some(b"250".to_vec()), "the control: the file reads");
    match view(&reopened, first) {
        Err(StoreError::SnapshotUnavailable { .. }) => {}
        Ok(read) => panic!(
            "a view below the newest version of a file an earlier build wrote was taken, and read the value it held, \
             100, as {read:?}"
        ),
        Err(e) => panic!("refused as another failure: {e:?}"),
    }
}

/// The files an earlier build left that the open takes as not recording the
/// newest commit their merge was given (ledger L-1948).
#[derive(Clone, Copy, Debug)]
enum Earlier {
    /// A `-full` output an earlier build of this release wrote, in this
    /// format and under the same name.
    FullOutput,
    /// Every segment file in format 4, as the 0.3.0 candidate and 0.2.1
    /// wrote them.
    Format4,
}

/// The key of the commit only the log holds at the start after an upgrade.
const LOGGED: &[u8] = b"logged";

/// A directory `earlier` wrote, two segment files in it and a delete its full
/// compaction purged, and an acknowledged commit only its log holds: synced,
/// never spilled, as a stop leaves every commit after the last spill.
fn an_earlier_builds_directory_with_a_commit_only_its_log_holds(dir: &Path, earlier: Earlier) {
    let (store, cache) = open(dir);
    let kept = store.put(&pfx(), b"other", StoredValue::Plain(b"kept".to_vec())).expect("put");
    spill_and_checkpoint(&store, dir, &cache);
    store.put(&pfx(), KEY, StoredValue::Plain(b"100".to_vec())).expect("put");
    spill_and_checkpoint(&store, dir, &cache);
    store.delete(&pfx(), KEY);
    spill_and_checkpoint(&store, dir, &cache);
    let (retired, _) = store.compact_paged_to_dir(dir, &cache).expect("compact");
    assert!(retired >= 2, "the premise: the compaction purged the delete and the value below it");
    // A second file, so a full compaction after the restart has two inputs
    // without the log's commit.
    store.put(&pfx(), b"second", StoredValue::Plain(b"s".to_vec())).expect("put");
    spill_and_checkpoint(&store, dir, &cache);
    store.put(&pfx(), LOGGED, StoredValue::Plain(b"durable".to_vec())).expect("put");
    store.sync_pending().expect("the commit is durable in the log");
    drop(store);
    match earlier {
        Earlier::FullOutput => rewrite_as_an_earlier_builds_full_output(&full_output(dir), kept),
        Earlier::Format4 => {
            let mut rewritten = 0;
            for entry in std::fs::read_dir(dir).expect("read_dir") {
                let path = entry.expect("entry").path();
                if path.extension().and_then(|e| e.to_str()) == Some("seg") {
                    rewrite_as_format_4(&path);
                    rewritten += 1;
                }
            }
            assert_eq!(rewritten, 2, "the premise: the compaction's output and the spill after it");
        }
    }
}

/// A start after an upgrade replays the commits only the log holds, below
/// the clock the open put past the earlier build's file. A full compaction
/// runs before anything else seals or spills them, as the store's caller may
/// run one as soon as the open returns, and the process stops with nothing
/// spilled since. The next start still reads the commit: the compaction's
/// output says it covers every commit up to that clock, and the start skips
/// each log record it covers.
#[test]
fn a_commit_only_the_log_held_at_an_upgrade_start_survives_the_full_compaction_after_it() {
    let mut lost = Vec::new();
    for earlier in [Earlier::FullOutput, Earlier::Format4] {
        let dir = TmpDir::new("logged");
        an_earlier_builds_directory_with_a_commit_only_its_log_holds(dir.path(), earlier);

        let (reopened, cache) = open(dir.path());
        assert_eq!(
            reopened.get(&pfx(), LOGGED),
            Some(b"durable".to_vec()),
            "the control: the start replayed the log ({earlier:?})"
        );
        // What a boot reports as replayed is what the start replayed, sealed
        // or not.
        assert_eq!(reopened.records_replayed_at_open(), 1, "the start's replay was not counted ({earlier:?})");
        let (_, _) = reopened.compact_paged_to_dir(dir.path(), &cache).expect("compact");
        assert_eq!(reopened.get(&pfx(), LOGGED), Some(b"durable".to_vec()), "the control: read after the compaction");
        // A crash: nothing spilled since the compaction, and the log still
        // holds the commit.
        drop(reopened);

        let (again, _cache) = open(dir.path());
        if again.get(&pfx(), LOGGED) != Some(b"durable".to_vec()) {
            lost.push(earlier);
        }
        assert_eq!(again.get(&pfx(), b"second"), Some(b"s".to_vec()), "the control: what was spilled reads");
        assert_eq!(again.get(&pfx(), KEY), None, "the purged key came back");
    }
    assert!(
        lost.is_empty(),
        "an acknowledged commit only the log held at the start after an upgrade was lost to the full compaction \
         after it, for {lost:?}: the next start skipped its record as one the compaction's output covers"
    );
}

/// One ring, the directory's, kept across its starts.
fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

/// The paged directory opened with its WAL and `at_rest`, as a server opens
/// one that seals at rest.
fn open_with(dir: &Path, at_rest: Arc<AtRest>) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal_with(dir, 1 << 20, &dir.join("engram.wal"), Some(at_rest))
        .expect("open the paged directory under the keys")
}

/// The start that opts a plaintext directory an earlier build wrote in to
/// encryption at rest rewrites its segment files under the keys, a full
/// compaction of them, before it serves. The commits only the log held are
/// replayed first, below the clock the open put past the earlier build's
/// file. The process stops with nothing spilled since, and the next start,
/// under the keys, still reads the commit.
#[test]
fn a_commit_only_the_log_held_at_an_opt_in_to_encryption_at_rest_survives_its_rewrite() {
    let mut lost = Vec::new();
    for earlier in [Earlier::FullOutput, Earlier::Format4] {
        let dir = TmpDir::new("logged-opt-in");
        an_earlier_builds_directory_with_a_commit_only_its_log_holds(dir.path(), earlier);
        let ring = ring();

        let opting_in = AtRest::new(Arc::clone(&ring), Arc::new(|| 2_000));
        opting_in.set_opting_in(true);
        let (opted, _cache) = open_with(dir.path(), opting_in);
        let files = std::fs::read_dir(dir.path())
            .expect("read_dir")
            .filter(|e| e.as_ref().expect("entry").path().extension().and_then(|x| x.to_str()) == Some("seg"))
            .count();
        assert_eq!(files, 1, "the premise: the opt-in rewrote the directory's segment files into one");
        let _ = full_output(dir.path());
        assert_eq!(
            opted.get(&pfx(), LOGGED),
            Some(b"durable".to_vec()),
            "the control: the opt-in replayed the log ({earlier:?})"
        );
        // A crash: nothing spilled since the rewrite.
        drop(opted);

        let (again, _cache) = open_with(dir.path(), AtRest::new(Arc::clone(&ring), Arc::new(|| 3_000)));
        if again.get(&pfx(), LOGGED) != Some(b"durable".to_vec()) {
            lost.push(earlier);
        }
        assert_eq!(again.get(&pfx(), b"other"), Some(b"kept".to_vec()), "the control: what was spilled reads");
    }
    assert!(
        lost.is_empty(),
        "an acknowledged commit only the log held at the opt-in's start was lost to its rewrite, for {lost:?}: the \
         next start skipped its record as one the rewritten segments cover"
    );
}

/// A RESIDENT compaction in a store that spills — `Store::compact`, which
/// merges the segments not yet spilled — retires versions as a paged one
/// does, and its output is spilled later under a plain name (ledger L-1949).
/// It recorded only the newest version it kept, and an open counted no
/// plain-named file as a compaction's output: after a restart, a view below
/// what it retired was taken, and read the retired value as absent. Two
/// arms: a value the compaction retired under a newer one, and a value it
/// purged with the delete above it, which leaves no version at all to spill.
/// Either way a view at the value's point is refused after a restart, as it
/// was before, and the clock is past the newest commit the compaction merged.
#[test]
fn a_view_below_what_an_earlier_processs_resident_compaction_retired_is_refused_after_a_restart() {
    for arm in ["superseded", "purged with its delete"] {
        let dir = TmpDir::new("resident-compacted");
        let (store, cache) = open(dir.path());
        let first = store.put(&pfx(), KEY, StoredValue::Plain(b"100".to_vec())).expect("put");
        let newest = if arm == "superseded" {
            store.put(&pfx(), KEY, StoredValue::Plain(b"250".to_vec())).expect("put")
        } else {
            store.delete(&pfx(), KEY)
        };
        store.seal();
        assert_eq!(view(&store, first), Ok(Some(b"100".to_vec())), "{arm}: the control: the value is read at its point");
        let (retired, _) = store.compact();
        assert!(retired >= 1, "{arm}: the premise: the resident compaction retired the value");
        assert!(
            matches!(view(&store, first), Err(StoreError::SnapshotUnavailable { .. })),
            "{arm}: the premise: before the restart, a view below the compaction's watermark is refused"
        );
        // A write after it, sealed: its spill puts every segment on disk and
        // lets the log be checkpointed behind them.
        let later = store.put(&pfx(), b"later", StoredValue::Plain(b"after".to_vec())).expect("put");
        spill_and_checkpoint(&store, dir.path(), &cache);
        drop(store);

        let (reopened, _cache) = open(dir.path());
        match view(&reopened, first) {
            Err(StoreError::SnapshotUnavailable { .. }) => {}
            Ok(read) => panic!(
                "{arm}: after a restart, a view below an earlier process's resident compaction was taken, and read \
                 the value it held, 100, as {read:?}: the view floor is {}",
                reopened.view_floor()
            ),
            Err(e) => panic!("{arm}: refused as another failure: {e:?}"),
        }
        assert!(
            reopened.view_floor() >= newest,
            "{arm}: the restart put the view floor at {}, below the newest commit the compaction merged, {newest}",
            reopened.view_floor()
        );
        assert!(reopened.now_ts() >= later, "{arm}: the clock went back behind {later}: {}", reopened.now_ts());
        let read = if arm == "superseded" { Some(b"250".to_vec()) } else { None };
        assert_eq!(view(&reopened, newest), Ok(read), "{arm}: a point the compaction kept was refused");
        assert_eq!(
            reopened.as_of(later).map(|v| v.get(&pfx(), b"later")),
            Ok(Some(b"after".to_vec())),
            "{arm}: a point after the compaction was refused"
        );
    }
}

/// A replica's directory whose files cover commits up to a clock its open
/// moved past an earlier build's full compaction output (ledger L-1948), or
/// that a full compaction's output covers since: what its primary sends
/// keeps the primary's commit timestamps, below what the files cover
/// (ledger L-1967). Applied, such an entry went to the tail below that line;
/// a full compaction covered it without holding it, and the replica's next
/// open, which skips every log record at or below what its files cover,
/// skipped it: the replicated value was lost. It is refused by name, and
/// nothing of it is applied. Two arms: the open's moved clock, and a full
/// compaction's output that covers it, after the restart that followed.
#[test]
fn a_replicated_entry_below_what_the_replicas_files_cover_is_refused() {
    for arm in ["at the moved clock", "after a full compaction covered it"] {
        let dir = TmpDir::new("replica-below");
        let (store, cache) = open(dir.path());
        let kept = store.put(&pfx(), b"other", StoredValue::Plain(b"kept".to_vec())).expect("put");
        spill_and_checkpoint(&store, dir.path(), &cache);
        store.put(&pfx(), KEY, StoredValue::Plain(b"100".to_vec())).expect("put");
        spill_and_checkpoint(&store, dir.path(), &cache);
        store.delete(&pfx(), KEY);
        spill_and_checkpoint(&store, dir.path(), &cache);
        store.compact_paged_to_dir(dir.path(), &cache).expect("compact");
        drop(store);
        rewrite_as_an_earlier_builds_full_output(&full_output(dir.path()), kept);
        if arm == "after a full compaction covered it" {
            let (moved, cache) = open(dir.path());
            moved.compact_paged_to_dir(dir.path(), &cache).expect("compact");
        }

        // The primary's stream: its commits at its own clock, far below the
        // moved one.
        let primary = Store::new();
        primary.put(&pfx(), b"replicated", StoredValue::Plain(b"from the primary".to_vec())).expect("put");
        let stream = primary.log_tail(0);
        let (replica, cache) = open(dir.path());
        assert!(
            stream.iter().all(|e| e.header.commit_ts < replica.now_ts()),
            "{arm}: the premise: the primary's commits are below the replica's clock"
        );
        let mut refused = None;
        for e in &stream {
            match replica.apply_replicated(e) {
                Ok(()) => {}
                Err(e) => {
                    refused = Some(e);
                    break;
                }
            }
        }
        match refused {
            Some(e) => {
                let said = e.to_string();
                assert!(
                    said.contains("below") && said.contains("cover"),
                    "{arm}: the refusal does not say the entry is below what the files cover: {said}"
                );
                assert_eq!(replica.get(&pfx(), b"replicated"), None, "{arm}: a refused entry was applied");
            }
            None => {
                // Applied: a full compaction, a stop with nothing spilled
                // since, and the next open.
                replica.compact_paged_to_dir(dir.path(), &cache).expect("compact");
                drop(replica);
                let (reopened, _cache) = open(dir.path());
                assert_eq!(
                    reopened.get(&pfx(), b"replicated"),
                    Some(b"from the primary".to_vec()),
                    "{arm}: an entry replicated below what the replica's files cover was applied, and lost at its \
                     next open"
                );
                panic!("{arm}: an entry replicated below what the replica's files cover was applied");
            }
        }
    }
}

/// The refusal reaches a replica's caller by name (ledger L-1967's
/// re-review): `Replica::apply` hands `Store::apply_replicated`'s refusal on
/// as `ApplyError::BelowTheSegments`, never as a malformed entry. A replica
/// whose own segments cover a commit past its primary's next entry — here
/// writes made on the replica itself, sealed — refuses that entry, with
/// nothing of it applied, and its next sequence stays where it was.
#[test]
fn a_replica_refuses_an_entry_below_its_segments_by_name() {
    let primary = Store::new();
    primary.put(&pfx(), b"first", StoredValue::Plain(b"1".to_vec())).expect("put");
    let mut replica = engram_store::Replica::new();
    let applied = replica.apply(&primary.log_tail(0)).expect("the primary's first entry");
    assert_eq!(applied.applied, 1, "the premise: the first entry was applied");
    // Commits of the replica's own, past its primary's clock, sealed.
    replica.store().put(&pfx(), b"local", StoredValue::Plain(b"a".to_vec())).expect("put");
    replica.store().put(&pfx(), b"local", StoredValue::Plain(b"b".to_vec())).expect("put");
    replica.store().seal();
    primary.put(&pfx(), b"second", StoredValue::Plain(b"2".to_vec())).expect("put");
    let next = primary.log_tail(replica.next_seq());
    assert!(
        next.iter().all(|e| e.header.commit_ts < replica.store().now_ts()),
        "the premise: the primary's next entry commits below what the replica's segments cover"
    );
    let at = replica.next_seq();
    match replica.apply(&next) {
        Err(engram_store::ApplyError::BelowTheSegments { seq, commit_ts, covered }) => {
            assert_eq!(seq, at, "the refusal names another entry");
            assert!(commit_ts < covered, "the refusal says {commit_ts} is below {covered}");
        }
        other => panic!("an entry below what the replica's segments cover was answered {other:?}"),
    }
    assert_eq!(replica.store().get(&pfx(), b"second"), None, "a refused entry was applied");
    assert_eq!(replica.next_seq(), at, "the replica's next sequence moved past a refused entry");
}
