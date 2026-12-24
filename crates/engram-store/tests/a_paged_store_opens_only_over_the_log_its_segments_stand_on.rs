#![allow(clippy::disallowed_methods)]
//! A paged store opens only over the log its segments stand on (ledger
//! L-2188).
//!
//! The open verified the log's chain from the log's own anchor and nothing
//! tied that anchor to the segments: a probe on 2026-11-09 opened a restored
//! store over another store's log (and served that store's rows), over a
//! later copy of its own log (a state that never existed), and over no log
//! at all (every write after the last checkpoint gone), each without a word.
//! Each checkpoint now records, beside the segments and before it rotates the
//! log, the point the log is rotated to ([`engram_log::LogPoint`]); an open
//! takes only a log that stands on it, and `--accept-lost-log`
//! ([`PagedLogOpen::accept_lost_log`]) takes the segments alone, by name.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_log::{LOG_POINT_FILE, LogPoint, WAL_FILE, WAL_OWNER_MARKER};
use engram_store::paged::BlockCache;
use engram_store::{OpenPagedWalError, PagedLogOpen, Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-logpoint-{tag}-{}-{}",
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

fn px() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

const KEYS: u64 = 200;

/// A paged store over `root/store`, its log at `root/wal/engram.wal`.
struct Paged {
    store: Store,
    cache: Arc<BlockCache>,
    dir: PathBuf,
    wal: PathBuf,
}

fn open_with(root: &Path, opts: PagedLogOpen) -> Result<Paged, OpenPagedWalError> {
    let dir = root.join("store");
    let waldir = root.join("wal");
    std::fs::create_dir_all(&dir).expect("store dir");
    std::fs::create_dir_all(&waldir).expect("wal dir");
    // The log directory marked as the store's, as `place_wal` marks it for a
    // server given `--wal-dir`: the owner marker the rollback rule reads.
    let owner = waldir.join(WAL_OWNER_MARKER);
    if !owner.exists() {
        let named = std::fs::canonicalize(&dir).expect("canonical");
        std::fs::write(&owner, format!("{}\n", named.display())).expect("owner marker");
    }
    let wal = waldir.join(WAL_FILE);
    let (store, cache) = Store::open_paged_dir_with_wal_opts(&dir, 8 << 20, &wal, None, opts)?;
    Ok(Paged { store, cache, dir, wal })
}

fn open(root: &Path) -> Result<Paged, OpenPagedWalError> {
    open_with(root, PagedLogOpen::default())
}

impl Paged {
    /// Every key written with `tag`, made durable.
    fn write(&self, tag: &str) {
        for i in 0..KEYS {
            self.store
                .put(&px(), &i.to_be_bytes(), StoredValue::Plain(format!("{tag}-{i}").into_bytes()))
                .expect("put");
        }
        self.store.sync_pending().expect("sync");
    }

    /// A seal, a spill and the log checkpointed behind it, as the server's
    /// maintenance does.
    fn spill(&self) {
        self.store.seal();
        let (_, below) = self.store.spill_sealed_into_reporting(&self.dir, &self.cache).expect("spill");
        if let Some(below) = below {
            self.store.checkpoint_wal(below).expect("checkpoint");
        }
    }

    fn values(&self) -> Vec<Option<String>> {
        (0..KEYS)
            .map(|i| {
                self.store
                    .get_at(&px(), &i.to_be_bytes(), u64::MAX)
                    .map(|v| String::from_utf8_lossy(&v).to_string())
            })
            .collect()
    }
}

fn all(tag: &str) -> Vec<Option<String>> {
    (0..KEYS).map(|i| Some(format!("{tag}-{i}"))).collect()
}

fn point_of(dir: &Path) -> LogPoint {
    LogPoint::read(dir, None).expect("readable").expect("a point is recorded")
}

/// Copy the directory and its log, the store closed: a backup taken the old
/// way, or a volume snapshot. The owner marker is left behind, as one names
/// the place it was written in; the copy's first open marks its own.
fn copy_tree(from: &Path, to: &Path) {
    for sub in ["store", "wal"] {
        let (src, dst) = (from.join(sub), to.join(sub));
        std::fs::create_dir_all(&dst).expect("mkdir");
        for e in std::fs::read_dir(&src).expect("read").filter_map(Result::ok) {
            if e.path().is_file() && e.file_name() != WAL_OWNER_MARKER {
                std::fs::copy(e.path(), dst.join(e.file_name())).expect("copy");
            }
        }
    }
}

fn refused(r: Result<Paged, OpenPagedWalError>, what: &str) -> String {
    match r {
        Err(e @ OpenPagedWalError::LogNotTheSegments(_)) => e.to_string(),
        Err(other) => panic!("{what}: refused for another reason: {other}"),
        Ok(_) => panic!("{what}: opened"),
    }
}

#[test]
fn the_right_log_is_taken_and_a_new_store_records_its_point_at_once() {
    let root = Dir::new("right");
    let p = open(&root.0).expect("open");
    assert!(p.dir.join(LOG_POINT_FILE).is_file(), "the first open records a point");
    p.write("a");
    p.spill();
    p.write("b");
    let at = point_of(&p.dir);
    assert!(at.anchor.first_seq > 0, "the checkpoint moved the point: {at:?}");
    drop(p);
    let p = open(&root.0).expect("reopened over its own log");
    assert_eq!(p.values(), all("b"));
}

#[test]
fn another_stores_log_is_refused_and_nothing_is_replayed() {
    let root = Dir::new("foreign");
    let other = Dir::new("foreign-other");
    let a = open(&root.0).expect("open");
    a.write("a1");
    a.spill();
    a.write("a2");
    drop(a);
    let b = open(&other.0).expect("open");
    b.write("b1");
    b.spill();
    b.write("b2");
    let foreign = b.wal.clone();
    drop(b);
    std::fs::copy(&foreign, root.0.join("wal").join(WAL_FILE)).expect("the other store's log put in place");
    let said = refused(open(&root.0), "another store's log");
    assert!(said.contains("not the one this directory's segments stand on"), "{said}");
}

#[test]
fn a_later_copy_of_its_own_log_beside_an_older_copy_of_its_segments_is_refused() {
    let root = Dir::new("later");
    let older = Dir::new("later-older");
    let a = open(&root.0).expect("open");
    a.write("a1");
    a.spill();
    a.write("a2");
    drop(a);
    copy_tree(&root.0, &older.0);
    let a = open(&root.0).expect("reopen");
    a.write("a3");
    a.spill();
    a.write("a4");
    let later = a.wal.clone();
    drop(a);
    std::fs::copy(&later, older.0.join("wal").join(WAL_FILE)).expect("the later log beside the older segments");
    refused(open(&older.0), "a later copy of its own log");
}

#[test]
fn no_log_at_all_is_refused_without_a_new_one_made_even_before_the_first_checkpoint() {
    for spilled in [true, false] {
        let root = Dir::new("lost");
        let a = open(&root.0).expect("open");
        a.write("a1");
        if spilled {
            a.spill();
            a.write("a2");
        }
        let wal = a.wal.clone();
        drop(a);
        std::fs::remove_file(&wal).expect("the log lost");
        let said = refused(open(&root.0), "no log");
        assert!(said.contains("there is no log there"), "{said}");
        assert!(!wal.exists(), "a refused open makes no log in its place");
        let again = refused(open(&root.0), "no log, asked again");
        assert_eq!(said, again, "and refuses the same way each time");
    }
}

#[test]
fn accept_lost_log_takes_the_segments_alone_sets_aside_what_was_found_and_needs_no_flag_after() {
    let root = Dir::new("accept");
    let other = Dir::new("accept-other");
    let a = open(&root.0).expect("open");
    a.write("a1");
    a.spill();
    a.write("a2");
    let point = point_of(&a.dir);
    drop(a);
    let b = open(&other.0).expect("open");
    b.write("b1");
    let foreign = b.wal.clone();
    drop(b);
    let wal = root.0.join("wal").join(WAL_FILE);
    std::fs::copy(&foreign, &wal).expect("another store's log in place");
    let found = std::fs::read(&wal).expect("read");

    let p = open_with(&root.0, PagedLogOpen { accept_lost_log: true }).expect("taken with the flag");
    let lost = p.store.lost_log().expect("the open says what it took the segments alone over").clone();
    assert_eq!(lost.point.anchor, point.anchor, "the point the segments stand on");
    assert!(lost.found_records > 0);
    let aside = lost.set_aside.clone().expect("what was found is set aside");
    // Kept whole, under a name of its own: the same anchor and records (an
    // open grows a log's zero-filled space in place, so not the same bytes).
    let was = other.0.join("found.wal");
    std::fs::write(&was, &found).expect("write");
    let records = |path: &Path| {
        let (anchor, entries) = engram_log::Wal::read(path).expect("a log");
        (anchor, entries.iter().map(|e| e.hash).collect::<Vec<_>>())
    };
    assert_eq!(records(&aside), records(&was), "what was found is kept whole, under a name of its own");
    assert_eq!(p.values(), all("a1"), "the segments alone: a2 was only in the lost log, and nothing of b is here");
    assert_eq!(point_of(&p.dir).anchor, point.anchor, "the point is recorded again at once");
    p.write("a3");
    drop(p);

    let p = open(&root.0).expect("the next start needs no flag");
    assert!(p.store.lost_log().is_none());
    assert_eq!(p.values(), all("a3"));
    drop(p);

    // No log at all, with the flag: nothing to set aside.
    std::fs::remove_file(&wal).expect("lost again");
    let p = open_with(&root.0, PagedLogOpen { accept_lost_log: true }).expect("taken with the flag");
    let lost = p.store.lost_log().expect("said");
    assert!(lost.set_aside.is_none());
    assert_eq!(lost.found_records, 0);
    drop(p);

    // The flag over a log that stands: taken whole, nothing set aside.
    let p = open_with(&root.0, PagedLogOpen { accept_lost_log: true }).expect("open");
    assert!(p.store.lost_log().is_none(), "a log that stands is taken whole whatever the flag");
}

#[test]
fn a_crash_between_the_point_and_the_rotation_leaves_a_log_that_is_taken() {
    let root = Dir::new("crash");
    let a = open(&root.0).expect("open");
    a.write("a1");
    a.spill();
    a.write("a2");
    // The log as it stood before the next checkpoint, everything in it durable.
    let before = std::fs::read(&a.wal).expect("read");
    a.spill();
    let moved = point_of(&a.dir);
    drop(a);
    // As if the rotation never happened: the new point, the old log.
    std::fs::write(root.0.join("wal").join(WAL_FILE), &before).expect("the old log back");
    let p = open(&root.0).expect("the old log runs through the new point");
    assert_eq!(p.values(), all("a2"));
    assert_eq!(point_of(&p.dir), moved, "the point stands as the checkpoint recorded it");
}

/// After a rollback to a build that records no point, the log starts past
/// the point the segments recorded. That is refused like any other log that
/// does not stand on the point — another store's can look the same — and the
/// refusal names the one deliberate step: remove the point and start again,
/// which takes the log as one from before points and records a point.
#[test]
fn a_log_an_earlier_build_checkpointed_past_its_point_is_refused_and_taken_once_the_point_is_removed() {
    let root = Dir::new("rollback");
    let a = open(&root.0).expect("open");
    a.write("a1");
    a.spill();
    let old = std::fs::read(a.dir.join(LOG_POINT_FILE)).expect("read the point");
    let old_point = point_of(&a.dir);
    // An earlier build spills newer data and rotates the log, and records no
    // point: the point file it leaves is the one before.
    a.write("a2");
    a.spill();
    a.write("a3");
    let rotated = point_of(&a.dir);
    assert!(rotated.anchor.first_seq > old_point.anchor.first_seq);
    drop(a);
    let point_file = root.0.join("store").join(LOG_POINT_FILE);
    std::fs::write(&point_file, &old).expect("the earlier point back");
    let said = refused(open(&root.0), "a log past its point");
    assert!(
        said.contains("starts past the point") && said.contains(&format!("remove {}", point_file.display())),
        "the refusal names the step: {said}"
    );
    std::fs::remove_file(&point_file).expect("the step");
    let p = open(&root.0).expect("taken as a log from before points");
    assert_eq!(p.values(), all("a3"));
    assert_eq!(point_of(&p.dir).anchor, rotated.anchor, "and a point recorded, at the log's anchor");
}

/// Another store's log directory, its log further along than the point, beside
/// a store whose spill a crash cut short of its checkpoint (segments newer
/// than the point, as after an earlier build's checkpoint), is refused, and
/// the refusal says the directory is marked as another store's.
#[test]
fn a_foreign_log_directory_with_a_higher_anchor_beside_a_store_that_spilled_and_crashed_is_refused() {
    let root = Dir::new("spill-crash");
    let other = Dir::new("spill-crash-other");
    let a = open(&root.0).expect("open");
    a.write("a1");
    a.spill();
    a.write("a2");
    // The spill a crash cut short of its checkpoint.
    a.store.seal();
    a.store.spill_sealed_into_reporting(&a.dir, &a.cache).expect("spill");
    let point = point_of(&a.dir);
    drop(a);
    let b = open(&other.0).expect("open");
    for round in ["b1", "b2", "b3"] {
        b.write(round);
        b.spill();
    }
    b.write("b4");
    drop(b);
    let theirs = other.0.join("wal");
    let anchor = engram_log::Wal::read_anchor(&theirs.join(WAL_FILE)).expect("an anchor");
    assert!(anchor.first_seq > point.anchor.first_seq, "the premise: the other log starts past this store's point");
    // Its log directory, marker and all, in this store's log directory's place.
    let ours = root.0.join("wal");
    std::fs::remove_dir_all(&ours).expect("rm");
    std::fs::create_dir_all(&ours).expect("mkdir");
    for name in [WAL_FILE, WAL_OWNER_MARKER] {
        std::fs::copy(theirs.join(name), ours.join(name)).expect("copy");
    }
    let said = refused(open(&root.0), "another store's log directory, its log past the point");
    assert!(said.contains("marked as another store's"), "{said}");
}

#[test]
fn a_store_from_before_points_takes_its_log_and_records_one_at_once() {
    let root = Dir::new("before");
    let a = open(&root.0).expect("open");
    a.write("a1");
    a.spill();
    a.write("a2");
    drop(a);
    std::fs::remove_file(root.0.join("store").join(LOG_POINT_FILE)).expect("as an earlier build left it");
    let p = open(&root.0).expect("taken as it is");
    assert_eq!(p.values(), all("a2"));
    assert!(p.dir.join(LOG_POINT_FILE).is_file(), "and a point recorded at once");
}

#[test]
fn a_point_that_is_not_whole_is_refused_by_name() {
    let root = Dir::new("torn");
    let a = open(&root.0).expect("open");
    a.write("a1");
    a.spill();
    drop(a);
    let path = root.0.join("store").join(LOG_POINT_FILE);
    let mut bytes = std::fs::read(&path).expect("read");
    bytes[20] ^= 1;
    std::fs::write(&path, &bytes).expect("write");
    match open(&root.0) {
        Err(e @ OpenPagedWalError::Point(_)) => assert!(e.to_string().contains(LOG_POINT_FILE), "{e}"),
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("opened over an altered point"),
    }
}
